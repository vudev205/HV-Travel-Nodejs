const { getDb } = require('../config/db');
const cache = require('./cache');
const {
  toNumber,
  slugify,
  getTourStartingPrice,
  getTourCover,
  getTourDurationText,
  getTourDiscount
} = require('./dataHelpers');

const MODEL_DOC_ID = 'tour_svd_v1';
const MODEL_CACHE_KEY = 'ml:svd_model_v1';
const AUTO_RETRAIN_BATCH_THRESHOLD = Math.max(1, parseInt(process.env.ML_AUTO_RETRAIN_THRESHOLD, 10) || 5);
let _inFlightAutoRetrain = null;

// Deterministic PRNG for reproducible 80/20 split and initial latent weights
function mulberry32(seed) {
  let a = seed >>> 0;
  return function next() {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function clamp(val, min, max) {
  return Math.max(min, Math.min(max, val));
}

function dot(a, b) {
  let sum = 0;
  for (let i = 0; i < a.length; i++) sum += a[i] * b[i];
  return sum;
}

function cosineSim(a, b) {
  let ab = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i++) {
    ab += a[i] * b[i];
    na += a[i] * a[i];
    nb += b[i] * b[i];
  }
  const denom = Math.sqrt(na) * Math.sqrt(nb);
  return denom > 1e-9 ? ab / denom : 0;
}

function bookingToImplicitScore(booking) {
  const st = String(booking.status || '').toLowerCase();
  const pay = String(booking.paymentStatus || '').toLowerCase();
  if (st === 'cancelled' || st === 'refunded' || pay === 'refunded') return 1.6;
  if (st === 'completed' || st === 'paid' || pay === 'full' || pay === 'paid') return 4.8;
  if (st === 'confirmed') return 4.3;
  return 3.6; // Pending booking still shows strong purchase intent
}

async function buildInteractionDataset(db) {
  const [tours, bookings, reviews] = await Promise.all([
    db.collection('Tours').find({ status: { $nin: ['Deleted', 'Hidden', 'Draft'] } }, {
      projection: { _id: 1, code: 1, name: 1, slug: 1, destination: 1, price: 1, duration: 1, rating: 1, reviewCount: 1, images: 1, status: 1, departures: 1, cancellationPolicy: 1 }
    }).toArray(),
    db.collection('Bookings').find({ isDeleted: { $ne: true } }, {
      projection: { _id: 1, customerId: 1, tourId: 1, 'tourSnapshot.code': 1, 'tourSnapshot.name': 1, status: 1, paymentStatus: 1, 'contactInfo.email': 1 }
    }).toArray(),
    db.collection('Reviews').find({
      $or: [
        { moderationStatus: 'Approved' },
        { isApproved: true, moderationStatus: { $ne: 'Rejected' } },
        { moderationStatus: { $exists: false }, isApproved: { $ne: false } }
      ]
    }, {
      projection: { customerId: 1, tourId: 1, bookingId: 1, rating: 1 }
    }).toArray()
  ]);

  const tourIdSet = new Set(tours.map((t) => String(t._id)));
  const tourByCode = new Map();
  const tourMatchers = [];
  for (const t of tours) {
    const tid = String(t._id);
    if (t.code) tourByCode.set(String(t.code).trim().toUpperCase(), tid);
    const cityNorm = slugify(t.destination?.city || '').replace(/-/g, ' ');
    const nameNorm = slugify(t.name || '').replace(/-/g, ' ');
    if (cityNorm) tourMatchers.push({ needle: cityNorm, tid });
    if (nameNorm) tourMatchers.push({ needle: nameNorm.slice(0, 24), tid });
  }

  // Bridge historical re-seeded tourIds / bookingIds back to current active Tours via tourSnapshot.code or accent-folded city/name
  const legacyTourIdMap = new Map();
  const bookingIdToTourId = new Map();

  function resolveBookingTourId(b) {
    const rawTid = String(b.tourId || '').trim();
    if (tourIdSet.has(rawTid)) return rawTid;
    const snapCode = String(b.tourSnapshot?.code || '').trim().toUpperCase();
    if (snapCode && tourByCode.has(snapCode)) {
      const mapped = tourByCode.get(snapCode);
      if (rawTid) legacyTourIdMap.set(rawTid, mapped);
      return mapped;
    }
    const snapNorm = slugify(b.tourSnapshot?.name || '').replace(/-/g, ' ');
    if (snapNorm) {
      for (const m of tourMatchers) {
        if (m.needle.length >= 3 && snapNorm.includes(m.needle)) {
          if (rawTid) legacyTourIdMap.set(rawTid, m.tid);
          return m.tid;
        }
      }
    }
    return null;
  }

  const pairMap = new Map(); // key = `${u}::${t}` -> { userKey, tourId, score, source }
  let bookingSamples = 0;
  let reviewSamples = 0;

  // 1. Implicit feedback from Bookings
  for (const b of bookings) {
    const tourId = resolveBookingTourId(b);
    if (!tourId) continue;
    bookingIdToTourId.set(String(b._id), tourId);

    const rawUser = b.customerId
      ? String(b.customerId).trim()
      : String(b.contactInfo?.email || '').trim().toLowerCase();
    if (!rawUser) continue;

    const score = bookingToImplicitScore(b);
    const key = `${rawUser}::${tourId}`;
    const prev = pairMap.get(key);
    if (!prev || score > prev.score) {
      pairMap.set(key, { userKey: rawUser, tourId, score, source: 'booking' });
    }
    bookingSamples += 1;
  }

  // 2. Explicit feedback from Reviews (takes precedence over implicit booking score)
  for (const r of reviews) {
    const rawTid = String(r.tourId || '').trim();
    const rawBid = String(r.bookingId || '').trim();
    const tourId = (tourIdSet.has(rawTid) && rawTid)
      || (rawBid && bookingIdToTourId.get(rawBid))
      || (rawTid && legacyTourIdMap.get(rawTid))
      || null;
    const rawUser = String(r.customerId || '').trim();
    if (!tourId || !rawUser) continue;

    const rating = clamp(toNumber(r.rating, 0), 1, 5);
    if (rating <= 0) continue;

    const key = `${rawUser}::${tourId}`;
    pairMap.set(key, { userKey: rawUser, tourId, score: rating, source: 'review' });
    reviewSamples += 1;
  }

  const interactions = Array.from(pairMap.values());
  return {
    tours,
    interactions,
    rawCounts: {
      tours: tours.length,
      bookingsMatched: bookingSamples,
      reviewsMatched: reviewSamples,
      uniquePairs: interactions.length
    }
  };
}

function evaluateSplit(samples, mu, userBias, itemBias, P, Q) {
  if (!samples.length) return { rmse: 0, mae: 0 };
  let sqErr = 0;
  let absErr = 0;
  for (const s of samples) {
    const bu = userBias[s.u] || 0;
    const bi = itemBias[s.i] || 0;
    const pu = P[s.u];
    const qi = Q[s.i];
    const pred = clamp(mu + bu + bi + (pu && qi ? dot(pu, qi) : 0), 1, 5);
    const diff = s.r - pred;
    sqErr += diff * diff;
    absErr += Math.abs(diff);
  }
  return {
    rmse: Math.round(Math.sqrt(sqErr / samples.length) * 10000) / 10000,
    mae: Math.round((absErr / samples.length) * 10000) / 10000
  };
}

function computeHitRateAtK(valSamples, trainByUser, itemCount, mu, userBias, itemBias, P, Q, k = 4) {
  const positiveValByUser = new Map();
  for (const s of valSamples) {
    if (s.r >= 4.0) {
      if (!positiveValByUser.has(s.u)) positiveValByUser.set(s.u, new Set());
      positiveValByUser.get(s.u).add(s.i);
    }
  }

  let evaluatedUsers = 0;
  let hits = 0;
  for (const [u, targetItems] of positiveValByUser.entries()) {
    const seen = trainByUser.get(u) || new Set();
    const candidates = [];
    for (let i = 0; i < itemCount; i++) {
      if (seen.has(i)) continue;
      const score = mu + (userBias[u] || 0) + (itemBias[i] || 0) + dot(P[u], Q[i]);
      candidates.push({ i, score });
    }
    if (candidates.length === 0) continue;
    candidates.sort((a, b) => b.score - a.score);
    const topK = candidates.slice(0, k);
    evaluatedUsers += 1;
    if (topK.some((c) => targetItems.has(c.i))) hits += 1;
  }

  return evaluatedUsers > 0 ? Math.round((hits / evaluatedUsers) * 1000) / 10 : 0; // percentage
}

async function trainSvdModel(options = {}) {
  const factors = clamp(parseInt(options.factors, 10) || 6, 2, 24);
  const epochs = clamp(parseInt(options.epochs, 10) || 50, 10, 150);
  const learningRate = Number(options.lr) > 0 ? Number(options.lr) : 0.012;
  const reg = Number(options.reg) > 0 ? Number(options.reg) : 0.28;
  const seed = parseInt(options.seed, 10) || 42;

  const db = await getDb();
  const { tours, interactions, rawCounts } = await buildInteractionDataset(db);
  const startedAt = Date.now();

  const userIndexMap = new Map();
  const itemIndexMap = new Map();
  const userIds = [];
  const tourIds = [];

  for (const t of tours) {
    const tid = String(t._id);
    if (!itemIndexMap.has(tid)) {
      itemIndexMap.set(tid, tourIds.length);
      tourIds.push(tid);
    }
  }

  const indexed = [];
  for (const row of interactions) {
    let u = userIndexMap.get(row.userKey);
    if (u === undefined) {
      u = userIds.length;
      userIndexMap.set(row.userKey, u);
      userIds.push(row.userKey);
    }
    const i = itemIndexMap.get(row.tourId);
    if (i === undefined) continue;
    indexed.push({ u, i, r: row.score });
  }

  const rng = mulberry32(seed);
  // Deterministic shuffle for 80/20 Train/Validation split
  const shuffled = [...indexed];
  for (let idx = shuffled.length - 1; idx > 0; idx--) {
    const j = Math.floor(rng() * (idx + 1));
    [shuffled[idx], shuffled[j]] = [shuffled[j], shuffled[idx]];
  }

  const splitIdx = Math.max(1, Math.floor(shuffled.length * 0.8));
  const trainSet = shuffled.slice(0, splitIdx);
  const valSet = shuffled.slice(splitIdx);

  const trainByUser = new Map();
  let sumR = 0;
  for (const s of trainSet) {
    sumR += s.r;
    if (!trainByUser.has(s.u)) trainByUser.set(s.u, new Set());
    trainByUser.get(s.u).add(s.i);
  }
  const mu = trainSet.length > 0 ? sumR / trainSet.length : 4.2;

  // Baseline RMSE (always predicting global mean mu)
  let baseSq = 0;
  for (const s of valSet) baseSq += (s.r - mu) ** 2;
  const baselineValRmse = valSet.length > 0
    ? Math.round(Math.sqrt(baseSq / valSet.length) * 10000) / 10000
    : 0;

  // Initialize parameters
  const userBias = new Array(userIds.length).fill(0);
  const itemBias = new Array(tourIds.length).fill(0);
  const P = Array.from({ length: userIds.length }, () =>
    Array.from({ length: factors }, () => (rng() - 0.5) * 0.08)
  );
  const Q = Array.from({ length: tourIds.length }, () =>
    Array.from({ length: factors }, () => (rng() - 0.5) * 0.08)
  );

  const history = [];
  const epochOrder = [...trainSet];

  // Track best validation checkpoint (early-stopping regularization against overfitting)
  let bestValRmse = Infinity;
  let bestEpoch = 0;
  let bestSnapshot = null;

  for (let epoch = 1; epoch <= epochs; epoch++) {
    // Re-shuffle training order each epoch
    for (let idx = epochOrder.length - 1; idx > 0; idx--) {
      const j = Math.floor(rng() * (idx + 1));
      [epochOrder[idx], epochOrder[j]] = [epochOrder[j], epochOrder[idx]];
    }

    const lr = learningRate / (1 + 0.02 * (epoch - 1));

    for (const s of epochOrder) {
      const pu = P[s.u];
      const qi = Q[s.i];
      const pred = mu + userBias[s.u] + itemBias[s.i] + dot(pu, qi);
      const err = s.r - pred;

      userBias[s.u] += lr * (err - reg * userBias[s.u]);
      itemBias[s.i] += lr * (err - reg * itemBias[s.i]);

      for (let f = 0; f < factors; f++) {
        const pVal = pu[f];
        const qVal = qi[f];
        pu[f] += lr * (err * qVal - reg * pVal);
        qi[f] += lr * (err * pVal - reg * qVal);
      }
    }

    const vaCheck = evaluateSplit(valSet, mu, userBias, itemBias, P, Q);
    if (vaCheck.rmse < bestValRmse) {
      bestValRmse = vaCheck.rmse;
      bestEpoch = epoch;
      bestSnapshot = {
        userBias: [...userBias],
        itemBias: [...itemBias],
        P: P.map((v) => [...v]),
        Q: Q.map((v) => [...v])
      };
    }

    if (epoch === 1 || epoch % 5 === 0 || epoch === epochs) {
      const tr = evaluateSplit(trainSet, mu, userBias, itemBias, P, Q);
      history.push({
        epoch,
        trainRmse: tr.rmse,
        valRmse: vaCheck.rmse,
        trainMae: tr.mae,
        valMae: vaCheck.mae
      });
    }
  }

  // Restore best-generalization checkpoint weights
  const finalUserBias = bestSnapshot ? bestSnapshot.userBias : userBias;
  const finalItemBias = bestSnapshot ? bestSnapshot.itemBias : itemBias;
  const finalP = bestSnapshot ? bestSnapshot.P : P;
  const finalQ = bestSnapshot ? bestSnapshot.Q : Q;

  // Content-guided projection for cold-start active tours that have 0 training interactions yet
  const itemTrainCounts = new Array(tourIds.length).fill(0);
  for (const s of trainSet) itemTrainCounts[s.i] = (itemTrainCounts[s.i] || 0) + 1;
  const tourMetaByIdx = tours.map((t) => ({
    city: slugify(t.destination?.city || ''),
    region: slugify(t.destination?.region || ''),
    price: getTourStartingPrice(t),
    days: toNumber(t.duration?.days, 3)
  }));
  for (let i = 0; i < tourIds.length; i++) {
    if (itemTrainCounts[i] > 0) continue;
    const me = tourMetaByIdx[i];
    const qProj = new Array(factors).fill(0);
    let bSum = 0;
    let wSum = 0;
    for (let j = 0; j < tourIds.length; j++) {
      if (j === i || itemTrainCounts[j] <= 0) continue;
      const other = tourMetaByIdx[j];
      let w = 0.15;
      if (me.city && other.city && me.city === other.city) w += 3.0;
      if (me.region && other.region && me.region === other.region) w += 1.5;
      if (me.price > 0 && other.price > 0 && (Math.abs(me.price - other.price) / Math.max(me.price, other.price)) <= 0.3) w += 1.2;
      if (Math.abs(me.days - other.days) <= 1) w += 0.8;
      for (let f = 0; f < factors; f++) qProj[f] += finalQ[j][f] * w;
      bSum += (finalItemBias[j] || 0) * w;
      wSum += w;
    }
    if (wSum > 0) {
      for (let f = 0; f < factors; f++) finalQ[i][f] = qProj[f] / wSum;
      finalItemBias[i] = (bSum / wSum) * 0.5;
    }
  }

  const finalTrain = evaluateSplit(trainSet, mu, finalUserBias, finalItemBias, finalP, finalQ);
  const finalVal = evaluateSplit(valSet, mu, finalUserBias, finalItemBias, finalP, finalQ);
  const hitRateAt4 = computeHitRateAtK(valSet, trainByUser, tourIds.length, mu, finalUserBias, finalItemBias, finalP, finalQ, 4);
  const durationMs = Math.max(1, Date.now() - startedAt);

  // Compact arrays to 5 decimals for clean storage in MongoDB
  const roundVec = (vec) => vec.map((v) => Math.round(v * 100000) / 100000);
  const roundArr = (arr) => arr.map((v) => Math.round(v * 100000) / 100000);

  const seenByUser = {};
  for (const row of interactions) {
    if (!seenByUser[row.userKey]) seenByUser[row.userKey] = [];
    if (!seenByUser[row.userKey].includes(row.tourId)) {
      seenByUser[row.userKey].push(row.tourId);
    }
  }

  const now = new Date();
  const trigger = String(options.trigger || 'manual').trim().slice(0, 40);
  const triggerDetail = String(options.triggerDetail || '').trim().slice(0, 140);

  const modelDoc = {
    _id: MODEL_DOC_ID,
    algorithm: 'Biased SVD Matrix Factorization (SGD + L2)',
    version: `svd-${now.toISOString().slice(0, 19).replace(/[-:T]/g, '')}`,
    trainedAt: now,
    trainDurationMs: durationMs,
    pendingOnlineUpdates: 0,
    autoRetrainThreshold: AUTO_RETRAIN_BATCH_THRESHOLD,
    lastAutoRetrain: {
      trigger,
      detail: triggerDetail,
      at: now,
      durationMs,
      valRmse: finalVal.rmse,
      hitRateAt4Pct: hitRateAt4
    },
    hyperparameters: { factors, epochs, bestEpoch, learningRate, reg, splitRatio: '80/20', seed },
    datasetStats: {
      ...rawCounts,
      uniqueUsers: userIds.length,
      trainSamples: trainSet.length,
      valSamples: valSet.length
    },
    metrics: {
      baselineValRmse,
      trainRmse: finalTrain.rmse,
      valRmse: finalVal.rmse,
      trainMae: finalTrain.mae,
      valMae: finalVal.mae,
      rmseImprovementPct: baselineValRmse > 0
        ? Math.round(((baselineValRmse - finalVal.rmse) / baselineValRmse) * 1000) / 10
        : 0,
      hitRateAt4Pct: hitRateAt4
    },
    history,
    mu: Math.round(mu * 100000) / 100000,
    userIds,
    tourIds,
    seenByUser,
    userBias: roundArr(finalUserBias),
    itemBias: roundArr(finalItemBias),
    P: finalP.map(roundVec),
    Q: finalQ.map(roundVec)
  };

  await db.collection('MlModels').replaceOne(
    { _id: MODEL_DOC_ID },
    modelDoc,
    { upsert: true }
  );

  cache.set(MODEL_CACHE_KEY, modelDoc, 300000);
  return modelDoc;
}

/**
 * Instant Content-Guided Latent Fold-In for newly created tours (< 5 ms, O(M * k)).
 * Eliminates the 5-minute batch retrain bottleneck & cold-start problem when adding a new tour:
 * projects the new tour directly into learned latent space Q using weighted neighbors
 * (same city, same region, similar price tier, similar duration) without retraining P or Q.
 */
async function foldInNewTourIncremental(newTour) {
  if (!newTour || !newTour._id) return null;
  const startedAt = Date.now();
  const db = await getDb();
  const model = await getOrTrainModel();
  const newTid = String(newTour._id);

  if (model.tourIds.includes(newTid)) {
    return { skipped: true, tourId: newTid, durationMs: Math.max(1, Date.now() - startedAt) };
  }

  const factors = model.hyperparameters?.factors || (model.Q[0]?.length || 6);
  const existingTours = await db.collection('Tours')
    .find({ status: { $ne: 'Deleted' }, _id: { $ne: newTour._id } }, {
      projection: { _id: 1, destination: 1, price: 1, duration: 1, departures: 1 }
    })
    .toArray();

  const itemIdxMap = new Map(model.tourIds.map((id, i) => [id, i]));
  const newCity = slugify(newTour.destination?.city || '');
  const newRegion = slugify(newTour.destination?.region || '');
  const newPrice = getTourStartingPrice(newTour);
  const newDays = toNumber(newTour.duration?.days, 3);

  const qNew = new Array(factors).fill(0);
  let biasSum = 0;
  let weightSum = 0;
  let neighborCount = 0;

  for (const t of existingTours) {
    const idx = itemIdxMap.get(String(t._id));
    if (idx === undefined || !model.Q[idx]) continue;

    let w = 0.15; // gentle global prior so even an unprecedented destination gets a valid vector
    const tCity = slugify(t.destination?.city || '');
    const tRegion = slugify(t.destination?.region || '');
    const tPrice = getTourStartingPrice(t);
    const tDays = toNumber(t.duration?.days, 3);

    if (newCity && tCity && newCity === tCity) w += 3.0;
    if (newRegion && tRegion && newRegion === tRegion) w += 1.5;
    if (newPrice > 0 && tPrice > 0) {
      const ratio = Math.abs(newPrice - tPrice) / Math.max(newPrice, tPrice);
      if (ratio <= 0.3) w += 1.2;
    }
    if (Math.abs(newDays - tDays) <= 1) w += 0.8;

    const qj = model.Q[idx];
    for (let f = 0; f < factors; f++) qNew[f] += qj[f] * w;
    biasSum += (model.itemBias[idx] || 0) * w;
    weightSum += w;
    if (w > 0.5) neighborCount += 1;
  }

  const roundedQ = qNew.map((v) => Math.round((weightSum > 0 ? v / weightSum : 0) * 100000) / 100000);
  const roundedBias = Math.round((weightSum > 0 ? (biasSum / weightSum) * 0.5 : 0) * 100000) / 100000;
  const durationMs = Math.max(1, Date.now() - startedAt);
  const now = new Date();

  model.tourIds.push(newTid);
  model.Q.push(roundedQ);
  model.itemBias.push(roundedBias);
  if (model.datasetStats) {
    model.datasetStats.tours = model.tourIds.length;
  }
  model.lastIncrementalUpdate = {
    type: 'item_fold_in',
    tourId: newTid,
    tourName: newTour.name || '',
    neighborCount,
    durationMs,
    at: now
  };

  await db.collection('MlModels').updateOne(
    { _id: MODEL_DOC_ID },
    {
      $push: { tourIds: newTid, Q: roundedQ, itemBias: roundedBias },
      $set: {
        'datasetStats.tours': model.tourIds.length,
        lastIncrementalUpdate: model.lastIncrementalUpdate
      }
    }
  );

  cache.set(MODEL_CACHE_KEY, model, 300000);
  return model.lastIncrementalUpdate;
}

/**
 * Online 1-step Stochastic Gradient Update (< 1 ms, O(k)) when a new booking or review arrives.
 * Updates only the single user vector P_u and single tour vector Q_i without full matrix retrain.
 */
async function updateInteractionOnline({ userKey, tourId, score }) {
  if (!userKey || !tourId) return null;
  const startedAt = Date.now();
  const db = await getDb();
  const model = await getOrTrainModel();
  const cleanUser = String(userKey).trim();
  const cleanTour = String(tourId).trim();
  const rating = clamp(toNumber(score, 4.2), 1, 5);

  const itemIdx = model.tourIds.indexOf(cleanTour);
  if (itemIdx === -1) return null;

  const factors = model.hyperparameters?.factors || (model.Q[0]?.length || 6);
  const lr = 0.015;
  const reg = model.hyperparameters?.reg || 0.28;

  let userIdx = model.userIds.indexOf(cleanUser);
  if (userIdx === -1) {
    userIdx = model.userIds.length;
    model.userIds.push(cleanUser);
    model.userBias.push(0);
    model.P.push(new Array(factors).fill(0));
  }

  const pu = [...model.P[userIdx]];
  const qi = [...model.Q[itemIdx]];
  let bu = model.userBias[userIdx] || 0;
  let bi = model.itemBias[itemIdx] || 0;

  // 3 lightweight online SGD micro-steps on the single (u, i) pair -> O(3k)
  for (let step = 0; step < 3; step++) {
    const pred = model.mu + bu + bi + dot(pu, qi);
    const err = rating - pred;
    bu += lr * (err - reg * bu);
    bi += lr * (err - reg * bi);
    for (let f = 0; f < factors; f++) {
      const pVal = pu[f];
      const qVal = qi[f];
      pu[f] += lr * (err * qVal - reg * pVal);
      qi[f] += lr * (err * pVal - reg * qVal);
    }
  }

  const round5 = (v) => Math.round(v * 100000) / 100000;
  model.userBias[userIdx] = round5(bu);
  model.itemBias[itemIdx] = round5(bi);
  model.P[userIdx] = pu.map(round5);
  model.Q[itemIdx] = qi.map(round5);
  if (!model.seenByUser) model.seenByUser = {};
  if (!Array.isArray(model.seenByUser[cleanUser])) model.seenByUser[cleanUser] = [];
  if (!model.seenByUser[cleanUser].includes(cleanTour)) {
    model.seenByUser[cleanUser].push(cleanTour);
  }

  const durationMs = Math.max(1, Date.now() - startedAt);
  const nextPending = (Number(model.pendingOnlineUpdates) || 0) + 1;
  model.pendingOnlineUpdates = nextPending;
  model.lastIncrementalUpdate = {
    type: 'online_sgd',
    tourId: cleanTour,
    durationMs,
    at: new Date()
  };

  await db.collection('MlModels').replaceOne({ _id: MODEL_DOC_ID }, model, { upsert: true });
  cache.set(MODEL_CACHE_KEY, model, 300000);

  // Automatic full retrain once accumulated online interactions hit threshold (re-balances global P, Q & metrics)
  if (nextPending >= AUTO_RETRAIN_BATCH_THRESHOLD) {
    await triggerAutoRetrain('online_threshold', `${nextPending} tương tác mới`).catch(() => null);
  }
  return model.lastIncrementalUpdate;
}

/**
 * Single-flight automatic full SVD retrain (~50 ms) invoked whenever Tours or Approved Reviews change,
 * or after N online interactions accumulate. Safe to await inside Vercel serverless functions.
 */
async function triggerAutoRetrain(reason = 'auto', detail = '') {
  if (_inFlightAutoRetrain) return _inFlightAutoRetrain;
  _inFlightAutoRetrain = (async () => {
    try {
      const db = await getDb();
      const existing = await db.collection('MlModels').findOne(
        { _id: MODEL_DOC_ID },
        { projection: { hyperparameters: 1 } }
      );
      const hp = existing?.hyperparameters || {};
      return await trainSvdModel({
        factors: hp.factors || 6,
        epochs: hp.epochs || 50,
        lr: hp.learningRate || 0.012,
        reg: hp.reg || 0.28,
        trigger: reason,
        triggerDetail: detail
      });
    } finally {
      _inFlightAutoRetrain = null;
    }
  })();
  return _inFlightAutoRetrain;
}

async function getOrTrainModel() {
  return cache.getOrSet(MODEL_CACHE_KEY, 300000, async () => {
    const db = await getDb();
    const existing = await db.collection('MlModels').findOne({ _id: MODEL_DOC_ID });
    if (existing && Array.isArray(existing.Q) && existing.Q.length > 0) {
      return existing;
    }
    return trainSvdModel();
  });
}

function getLatentSimilarTours(model, tourId, toursById, limit = 3) {
  const idx = model.tourIds.indexOf(String(tourId));
  if (idx === -1 || !model.Q[idx]) return [];
  const targetVec = model.Q[idx];
  const scored = [];
  for (let j = 0; j < model.tourIds.length; j++) {
    if (j === idx) continue;
    const tid = model.tourIds[j];
    const tour = toursById.get(tid);
    if (!tour) continue;
    scored.push({
      id: tid,
      name: tour.name,
      city: tour.destination?.city || 'Việt Nam',
      similarity: Math.round(cosineSim(targetVec, model.Q[j]) * 1000) / 1000
    });
  }
  scored.sort((a, b) => b.similarity - a.similarity);
  return scored.slice(0, limit);
}

async function recommendTours({ customerId = null, customerEmail = null, viewedTourIds = [], excludeTourId = null, limit = 4 } = {}) {
  const [model, tours] = await Promise.all([
    getOrTrainModel(),
    cache.getOrSet('public:tours_all', 45000, async () => {
      const db = await getDb();
      return db.collection('Tours').find({ status: { $nin: ['Deleted', 'Hidden', 'Draft'] } }).toArray();
    })
  ]);

  const factors = model.hyperparameters?.factors || (model.Q[0]?.length || 8);
  const itemIdxMap = new Map(model.tourIds.map((id, i) => [id, i]));
  const userIdxMap = new Map(model.userIds.map((id, i) => [id, i]));

  // 1. Resolve learned user vector P_u if user exists in training set
  let userIdx = -1;
  if (customerId && userIdxMap.has(String(customerId))) {
    userIdx = userIdxMap.get(String(customerId));
  } else if (customerEmail && userIdxMap.has(String(customerEmail).toLowerCase())) {
    userIdx = userIdxMap.get(String(customerEmail).toLowerCase());
  }

  // 2. Fold-in vector from recently clicked/viewed tours (handles guests & live session shifts)
  const cleanViewed = Array.isArray(viewedTourIds)
    ? viewedTourIds.map((id) => String(id || '').trim()).filter((id) => itemIdxMap.has(id)).slice(0, 8)
    : [];

  let foldVec = null;
  if (cleanViewed.length > 0) {
    foldVec = new Array(factors).fill(0);
    let weightSum = 0;
    cleanViewed.forEach((tid, pos) => {
      const w = 1 / (1 + pos * 0.35); // More recent views get higher weight
      const q = model.Q[itemIdxMap.get(tid)];
      if (q) {
        for (let f = 0; f < factors; f++) foldVec[f] += q[f] * w;
        weightSum += w;
      }
    });
    if (weightSum > 0) {
      for (let f = 0; f < factors; f++) foldVec[f] /= weightSum;
    }
  }

  // Combine learned P_u and live fold-in vector
  let activeVec = null;
  let activeBias = 0;
  let strategy = 'global_svd_bias';
  let strategyLabel = 'Những hành trình được nhiều du khách yêu thích nhất';

  if (userIdx !== -1 && foldVec) {
    activeVec = model.P[userIdx].map((v, f) => v * 0.65 + foldVec[f] * 0.35);
    activeBias = model.userBias[userIdx] || 0;
    strategy = 'svd_user_plus_session';
    strategyLabel = 'Chọn lọc dựa trên hành trình và điểm đến bạn quan tâm';
  } else if (userIdx !== -1) {
    activeVec = model.P[userIdx];
    activeBias = model.userBias[userIdx] || 0;
    strategy = 'svd_trained_user';
    strategyLabel = 'Chọn lọc riêng theo sở thích du lịch của bạn';
  } else if (foldVec) {
    activeVec = foldVec;
    strategy = 'svd_session_foldin';
    strategyLabel = 'Tương tự các hành trình bạn vừa khám phá';
  }

  const excludeSet = new Set();
  if (excludeTourId) excludeSet.add(String(excludeTourId));

  const userKeyResolved = userIdx !== -1 ? model.userIds[userIdx] : null;
  const previouslyBookedSet = new Set(
    (userKeyResolved && model.seenByUser && Array.isArray(model.seenByUser[userKeyResolved]))
      ? model.seenByUser[userKeyResolved]
      : []
  );

  const scored = [];
  tours.forEach((tour, tourArrIdx) => {
    const tid = String(tour._id);
    if (excludeSet.has(tid) || String(tour.status || '').toLowerCase() === 'soldout') return;
    const itemIdx = itemIdxMap.get(tid);
    const bi = itemIdx !== undefined ? (model.itemBias[itemIdx] || 0) : 0;
    const qi = itemIdx !== undefined ? model.Q[itemIdx] : null;

    let rawPred = model.mu + activeBias + bi;
    let affinityBonus = 0;
    if (activeVec && qi) {
      // Combine dot-product magnitude with directional cosine affinity in learned latent space Q
      // so popularity bias (itemBias) does not drown out individual user preferences P_u
      const d = dot(activeVec, qi);
      const dirSim = cosineSim(activeVec, qi);
      affinityBonus = strategy === 'svd_session_foldin'
        ? dirSim * 0.65
        : (d + dirSim * 0.45);
      rawPred += affinityBonus;
    }

    // Encourage fresh discovery by slightly down-ranking tours the user already booked or literally just viewed
    const recentlyViewed = cleanViewed.includes(tid);
    const alreadyBooked = previouslyBookedSet.has(tid);
    const rankScore = rawPred - (recentlyViewed ? 0.25 : 0) - (alreadyBooked ? 0.35 : 0);
    const predictedRating = Math.round(clamp(rawPred, 3.2, 5.0) * 10) / 10;

    scored.push({
      rankScore,
      predictedRating,
      tour: {
        id: tid,
        slug: tour.slug || tid,
        name: tour.name,
        city: tour.destination?.city || 'Việt Nam',
        region: tour.destination?.region || 'Việt Nam',
        duration: getTourDurationText(tour),
        price: getTourStartingPrice(tour),
        discount: getTourDiscount(tour),
        rating: toNumber(tour.rating, 4.8),
        reviewCount: toNumber(tour.reviewCount, 0),
        image: getTourCover(tour, tourArrIdx),
        freeCancel: Boolean(tour.cancellationPolicy?.isFreeCancellation)
      }
    });
  });

  scored.sort((a, b) => b.rankScore - a.rankScore);
  const items = scored.slice(0, clamp(limit, 1, 8)).map((s) => ({
    ...s.tour,
    predictedRating: s.predictedRating
  }));

  return {
    modelVersion: model.version,
    algorithm: model.algorithm,
    strategy,
    strategyLabel,
    metrics: model.metrics,
    items
  };
}

module.exports = {
  AUTO_RETRAIN_BATCH_THRESHOLD,
  trainSvdModel,
  triggerAutoRetrain,
  foldInNewTourIncremental,
  updateInteractionOnline,
  getOrTrainModel,
  recommendTours,
  getLatentSimilarTours
};

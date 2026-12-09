// Shared helpers for the back-office routers (moved verbatim from the former monolithic admin.routes.js)
const cache = require('../../services/cache');

const LOGIN_FAILED_MESSAGE = 'Email hoặc mật khẩu không chính xác. Sau 5 lần sai liên tiếp, đăng nhập từ thiết bị này sẽ bị tạm khóa 15 phút.';
const LOGIN_LOCKED_MESSAGE = 'Đăng nhập tạm thời bị khóa 15 phút do nhập sai nhiều lần. Vui lòng thử lại sau.';

function getCached(key) {
  return cache.get(`admin:${key}`);
}
function setCached(key, data, ttlMs = 20000) {
  cache.set(`admin:${key}`, data, ttlMs);
}
function clearAllCaches() {
  cache.invalidateAll();
}

function paginateList(list, rawPage, pageSize = 15) {
  const totalItems = list.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  const page = Math.min(Math.max(1, parseInt(rawPage, 10) || 1), totalPages);
  const items = list.slice((page - 1) * pageSize, page * pageSize);
  return { items, page, pageSize, totalItems, totalPages };
}

module.exports = { getCached, setCached, clearAllCaches, paginateList, LOGIN_FAILED_MESSAGE, LOGIN_LOCKED_MESSAGE };

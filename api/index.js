// Explicitly require ejs at serverless entrypoint so Vercel NFT always bundles it
require('ejs');
const app = require('../src/app');

module.exports = app;

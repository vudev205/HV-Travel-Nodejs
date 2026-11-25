const app = require('./app');

const PORT = parseInt(process.env.PORT, 10) || 3000;

app.listen(PORT, () => {
  console.log(`HV-Travel Node.js running at http://localhost:${PORT}`);
});

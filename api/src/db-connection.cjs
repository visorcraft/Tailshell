'use strict';

const fs = require('node:fs');

// Shared mysql2 settings for the pool and knex migrations.
// mysql2 3.26 fetches the server RSA public key on a plaintext connection
// only when allowPublicKeyRetrieval is set. The default Compose network
// has no TLS, so retrieval is allowed only while SSL is off. TLS never
// enables plaintext retrieval.

function envFlag(name, value) {
  if (value === undefined || value === null) return null;
  const normalized = String(value).trim().toLowerCase();
  if (normalized === '') return null;
  if (normalized === '1' || normalized === 'true' || normalized === 'yes' || normalized === 'on') {
    return true;
  }
  if (normalized === '0' || normalized === 'false' || normalized === 'no' || normalized === 'off') {
    return false;
  }
  throw new Error(`${name} must be true or false`);
}

function mysqlSslOptions(env) {
  const enabled = envFlag('DATABASE_SSL', env.DATABASE_SSL);
  const caPath = String(env.DATABASE_SSL_CA || '').trim();

  if (enabled === false) {
    if (caPath) {
      throw new Error('DATABASE_SSL is false but DATABASE_SSL_CA is set');
    }
    return null;
  }

  if (enabled !== true && caPath === '') return null;

  const ssl = { rejectUnauthorized: true };
  if (caPath) {
    ssl.ca = fs.readFileSync(caPath);
  }
  return ssl;
}

function mysqlConnectionOptions(env = process.env, overrides = {}) {
  const hasPassword = Object.prototype.hasOwnProperty.call(overrides, 'password');
  const options = {
    host: env.DATABASE_HOST,
    port: parseInt(env.DATABASE_PORT || '3306', 10),
    database: env.DATABASE_NAME,
    user: env.DATABASE_USER,
    password: hasPassword ? overrides.password : env.DATABASE_PASSWORD
  };

  const ssl = mysqlSslOptions(env);
  if (ssl) {
    options.ssl = ssl;
    return options;
  }

  const allowRetrieval = envFlag(
    'DATABASE_ALLOW_PUBLIC_KEY_RETRIEVAL',
    env.DATABASE_ALLOW_PUBLIC_KEY_RETRIEVAL
  );
  options.allowPublicKeyRetrieval = allowRetrieval === null ? true : allowRetrieval;
  return options;
}

module.exports = { mysqlConnectionOptions };

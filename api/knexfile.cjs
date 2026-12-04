const { mysqlConnectionOptions } = require('./src/db-connection.cjs');

module.exports = {
  client: 'mysql2',
  connection: mysqlConnectionOptions(),
  migrations: {
    directory: './migrations',
    tableName: 'knex_migrations'
  }
};

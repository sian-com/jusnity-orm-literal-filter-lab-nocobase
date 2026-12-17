'use strict';
// 架空の通知チャネル API のデータモデル（教材用。実在の製品のコードではない）。
const { Sequelize, DataTypes } = require('sequelize');

const sequelize = new Sequelize(process.env.DATABASE_URL, {
  dialect: 'postgres',
  logging: false,
  pool: { max: 5, min: 0, idle: 10000 },
});

const User = sequelize.define('LabUser', {
  id: { type: DataTypes.INTEGER, primaryKey: true, autoIncrement: true },
  username: { type: DataTypes.TEXT, allowNull: false },
  displayName: { type: DataTypes.TEXT, field: 'display_name' },
  email: { type: DataTypes.TEXT },
  role: { type: DataTypes.TEXT, allowNull: false },
  passwordHash: { type: DataTypes.TEXT, field: 'password_hash', allowNull: false },
}, { tableName: 'lab_users', timestamps: false });

const Session = sequelize.define('LabSession', {
  tokenHash: { type: DataTypes.TEXT, primaryKey: true, field: 'token_hash' },
  userId: { type: DataTypes.INTEGER, field: 'user_id', allowNull: false },
  expiresAt: { type: DataTypes.DATE, field: 'expires_at', allowNull: false },
}, { tableName: 'lab_sessions', timestamps: false });

const AuthMethod = sequelize.define('AuthMethod', {
  name: { type: DataTypes.TEXT, primaryKey: true },
  allowSignup: { type: DataTypes.BOOLEAN, field: 'allow_signup' },
}, { tableName: 'auth_methods', timestamps: false });

const NoticeChannel = sequelize.define('NoticeChannel', {
  id: { type: DataTypes.INTEGER, primaryKey: true },
  userId: { type: DataTypes.INTEGER, field: 'user_id', allowNull: false },
  title: { type: DataTypes.TEXT, allowNull: false },
}, { tableName: 'notice_channels', timestamps: false });

const LabMeta = sequelize.define('LabMeta', {
  key: { type: DataTypes.TEXT, primaryKey: true },
  value: { type: DataTypes.TEXT },
}, { tableName: 'lab_meta', timestamps: false });

module.exports = { sequelize, Sequelize, User, Session, AuthMethod, NoticeChannel, LabMeta };

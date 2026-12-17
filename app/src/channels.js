'use strict';
// 架空の「自分の通知チャネル一覧」（教材用）。各チャネルの最新の通知時刻（ミリ秒）で絞り込める。
// GET /api/channels?filter={"lastNoticeTs":{"$lt":<ミリ秒>}}
const { Sequelize, NoticeChannel } = require('./db');

const { Op } = Sequelize;

// チャネルごとの最新の通知時刻を求める、アプリが組み立てた固定の副問い合わせ
const LAST_TS_SQL = '(SELECT MAX(m.sent_at) FROM notice_messages AS m WHERE m.channel_id = "NoticeChannel"."id")';

class FilterError extends Error {}

// 最新の通知時刻の条件（lastNoticeTs.$lt の値より前）
function buildLastTsCondition(lt) {
  return Sequelize.literal(`${LAST_TS_SQL} < ${lt}`);
}

async function listChannels(user, filter) {
  const where = { userId: user.id };
  const lt = filter && filter.lastNoticeTs && filter.lastNoticeTs.$lt;
  if (lt) {
    where[Op.and] = [buildLastTsCondition(lt)];
  }
  const rows = await NoticeChannel.findAll({
    attributes: ['id', 'title', [Sequelize.literal(LAST_TS_SQL), 'lastNoticeTs']],
    where,
    order: [['id', 'ASC']],
    raw: true,
  });
  return rows.map((r) => ({
    id: r.id,
    title: r.title,
    lastNoticeTs: r.lastNoticeTs === null ? null : Number(r.lastNoticeTs),
  }));
}

module.exports = { LAST_TS_SQL, FilterError, buildLastTsCondition, listChannels };

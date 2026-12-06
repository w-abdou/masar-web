'use strict';
/** Small formatting helpers shared by routes and views. */
const TZ = 'Africa/Cairo';

const money = (piastres) => {
  const n = Math.abs(piastres) / 100;
  return n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
};
const moneyShort = (piastres) => {
  const n = Math.abs(piastres) / 100;
  return Number.isInteger(n) ? n.toLocaleString('en-US') : money(piastres);
};
const time = (ms) => new Date(ms).toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: true, timeZone: TZ });

function dayLabel(ms) {
  const d = new Date(ms).toLocaleDateString('en-CA', { timeZone: TZ });
  const today = new Date().toLocaleDateString('en-CA', { timeZone: TZ });
  const yest = new Date(Date.now() - 86400000).toLocaleDateString('en-CA', { timeZone: TZ });
  if (d === today) return 'TODAY';
  if (d === yest) return 'YESTERDAY';
  return new Date(ms).toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: TZ }).toUpperCase();
}
const dateTime = (ms) => new Date(ms).toLocaleString('en-GB', { timeZone: TZ, dateStyle: 'medium', timeStyle: 'medium' });
const monthYear = (ms) => new Date(ms).toLocaleDateString('en-US', { month: 'short', year: 'numeric', timeZone: TZ });

module.exports = { money, moneyShort, time, dayLabel, dateTime, monthYear, TZ };

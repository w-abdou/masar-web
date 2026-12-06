'use strict';
/**
 * Status messages are chosen from this fixed list by key (?msg=key / ?err=key).
 * User-controlled text is never reflected into a message.
 */
const MESSAGES = {
  verify_sent: 'Account request received. Check your email for a verification link, then sign in.',
  verified: 'Your email is verified. You can sign in now.',
  email_changed: 'Your email address has been updated. Please sign in again.',
  reset_sent: 'If an account exists for that email, we have sent a password reset link.',
  reset: 'Your password has been changed. Please sign in with your new password.',
  signedout: 'You have been signed out.',
  expired: 'Your session has ended. Please sign in again.',
  deleted: 'Your account and its data have been deleted.',
  verify_first: 'Please verify your email first. If your link expired, we have sent a new one.',
  saved: 'Your changes have been saved.',
  password_changed: 'Password changed. Other devices have been signed out.',
  email_pending: 'Check your new inbox for a confirmation link. Your email changes once you confirm it.',
  cache_cleared: 'Cached data in this browser has been cleared.',
  avatar_saved: 'Profile photo updated.',
  topup: 'Funds added to your Masar Pass.',
  duplicate: 'This request was already processed, so you were not charged twice.',
  paid: 'Fare paid. Have a good trip!',
  unlocked: 'Account unlocked.',
  role_changed: 'Role updated.',
  network_saved: 'Network data updated and re-signed.',
};

const ERRORS = {
  bad_link: 'This link is invalid or has expired.',
  upload_invalid: 'The file must be a real PNG, JPEG or WebP image.',
  upload_size: 'The image must be 2 MB or smaller.',
  upload_missing: 'Choose an image to upload.',
  reauth: 'Your current password is incorrect.',
  insufficient: 'Your balance is too low for this fare. Add funds first.',
  balance_cap: 'That top-up would take your balance over the EGP 10,000 limit.',
  last_admin: 'You cannot remove the last administrator.',
  self_role: 'You cannot change your own role.',
};

const pick = (dict, key) => (typeof key === 'string' && Object.prototype.hasOwnProperty.call(dict, key) ? dict[key] : null);

module.exports = { msg: (k) => pick(MESSAGES, k), err: (k) => pick(ERRORS, k) };

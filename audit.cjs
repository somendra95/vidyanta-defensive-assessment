'use strict';
const { randomUUID } = require('node:crypto');
const { isIP } = require('node:net');
const allowed = new Set([
  'login_success','login_failure','account_locked','logout','password_changed',
  'password_reset','session_revoked','session_invalid','access_denied',
  'data_export','profile_updated','notice_created','notice_edited','notice_deleted','role_changed',
  'account_disabled','settings_changed','csrf_failure','rate_limited',
  'input_rejected','application_error','service_started','service_stopped'
]);
const reasons = new Set(['invalid_credentials','role_required','not_owner',
  'expired','revoked','limit_reached','invalid_input','invalid_csrf','internal_error']);
const roles = new Set(['student','faculty','admin','system']);
const num = value => Number.isSafeInteger(value) && value > 0 ? value : null;

// Create this context once per request. Never use an incoming request ID.
function requestContext(socketAddress) {
  return Object.freeze({requestId: randomUUID(), ip: isIP(socketAddress) ? socketAddress : null});
}

function auditLogger(write, routeTemplates, clock = () => new Date()) {
  // Supply only literal, developer-defined method + route templates at setup.
  const routes = new Set(routeTemplates);
  return function record(context, fields) {
    const {event, outcome, status} = fields;
    if (!allowed.has(event) || !['success','failure','blocked'].includes(outcome))
      throw new TypeError('Unknown audit event or outcome');
    const row = {
      time: clock().toISOString(), event, outcome,
      severity: event === 'application_error' ? 'error' :
        outcome !== 'success' || ['role_changed','account_disabled','settings_changed'].includes(event) ? 'warn' : 'info',
      userId: num(fields.userId), role: roles.has(fields.role) ? fields.role : null,
      ip: isIP(context.ip) ? context.ip : null,
      requestId: typeof context.requestId === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(context.requestId) ? context.requestId : null,
      route: routes.has(fields.route) ? fields.route : null,
      resourceType: ['notice','account','settings'].includes(fields.resourceType) ? fields.resourceType : null,
      resourceId: num(fields.resourceId),
      status: Number.isInteger(status) && status>=100 && status<=599 ? status : null,
      reason: reasons.has(fields.reason) ? fields.reason : null
    };
    write(JSON.stringify(row) + '\n');
  };
}
module.exports = {requestContext,auditLogger};

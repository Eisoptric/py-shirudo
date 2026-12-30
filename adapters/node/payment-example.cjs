'use strict';

// The application registers this handler once during composition, before
// retaining any references. No service imports or payment data are required.
function registerPayment(slot, payment, { selectLabel, reject, record }) {
  const guarded = slot.wrap(payment.charge, {
    label: selectLabel,
    onBlocked: reject,
    onDecision: record,
  });
  return guarded.bind(payment);
}

exports.registerPayment = registerPayment;

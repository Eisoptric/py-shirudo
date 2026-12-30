package guard

import "context"

// BindUnary registers a stable handler of the form used by unary gRPC
// services. Choose one pure label projection and one slot per method when
// wiring the handler. An optional report callback should return promptly.
func BindUnary[Req, Resp any](
	slot *Slot,
	label func(Req) string,
	original func(context.Context, Req) (Resp, error),
	report func(Outcome),
) func(context.Context, Req) (Resp, error) {
	return func(ctx context.Context, request Req) (Resp, error) {
		pin := slot.Pin()
		value, outcome, err := Call(pin, label(request), func() (Resp, error) {
			return original(ctx, request)
		})
		if report != nil {
			publish(report, outcome)
		}
		return value, err
	}
}

// A failure in local telemetry must never turn a completed order into a
// failed request. Only the telemetry callback is enclosed here.
func publish(report func(Outcome), outcome Outcome) {
	defer func() { _ = recover() }()
	report(outcome)
}

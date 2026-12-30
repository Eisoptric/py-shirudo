import dev.dependshirudo.runtime.GuardSlot;
import dev.dependshirudo.runtime.GuardSlot.Mode;
import dev.dependshirudo.runtime.GuardSlot.Verdict;
import io.grpc.ManagedChannelBuilder;
import io.grpc.health.v1.HealthCheckRequest;
import io.grpc.health.v1.HealthCheckResponse;
import io.grpc.health.v1.HealthGrpc;
import io.opentelemetry.api.GlobalOpenTelemetry;
import io.opentelemetry.api.baggage.Baggage;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.context.Scope;
import oteldemo.AdService;
import oteldemo.AdServiceGrpc;
import oteldemo.Demo.AdRequest;
import oteldemo.Demo.AdResponse;

import java.util.concurrent.TimeUnit;

/** One test-only caller of the official Demo 2.2.0 ad service on isolated loopback. */
public final class AdJourney {
    private static final String A = "binoculars";
    private static final String B = "accessories";

    private static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }

    // Only calls through this fixture's typed client are guarded. The server is unchanged.
    private static final class Ads {
        private final AdServiceGrpc.AdServiceBlockingStub stub;
        private final GuardSlot slot = new GuardSlot();
        private int rpcCalls;

        Ads(AdServiceGrpc.AdServiceBlockingStub stub) { this.stub = stub; }

        record Pending(GuardSlot.Snapshot snapshot, AdRequest request) {}

        Pending begin(String category) {
            var snapshot = slot.pin();
            return new Pending(snapshot, AdRequest.newBuilder().addContextKeys(category).build());
        }

        AdResponse finish(Pending pending, int generation, Verdict expected) {
            var request = pending.request();
            var decision = pending.snapshot().evaluate(request.getContextKeys(0));
            check(decision.generation() == generation, "wrong generation");
            check(decision.verdict() == expected, "wrong verdict");
            int before = rpcCalls;
            var originalTrace = Span.current().getSpanContext();
            check(originalTrace.isValid(), "missing trace");
            try {
                AdResponse result = decision.invoke(() -> {
                    rpcCalls++;
                    return stub.withDeadlineAfter(8, TimeUnit.SECONDS).getAds(request);
                });
                check(rpcCalls == before + 1 && expected != Verdict.BLOCKED, "unexpected RPC count");
                return result;
            } catch (GuardSlot.Refusal refused) {
                check(expected == Verdict.BLOCKED && refused.generation() == generation, "wrong refusal");
                check(rpcCalls == before, "RPC happened on refusal");
                return null;
            } finally {
                check(Span.current().getSpanContext().equals(originalTrace), "caller trace changed");
            }
        }
    }

    private static void exercise(Ads ads) {
        var binos = ads.finish(ads.begin(A), 0, Verdict.PASS);
        var accessories = ads.finish(ads.begin(B), 0, Verdict.PASS);
        check(binos.getAdsCount() == 1 && accessories.getAdsCount() == 3,
              "expected targeted Demo responses");

        ads.slot.apply(1, Mode.OBSERVE, 64, "bino");
        check(binos.equals(ads.finish(ads.begin(A), 1, Verdict.WOULD_BLOCK)), "observation changed reply");
        ads.slot.apply(2, Mode.ENFORCE, 64, "bino");
        ads.finish(ads.begin(A), 2, Verdict.BLOCKED);
        var held = ads.begin(B);
        ads.slot.apply(3, Mode.ENFORCE, 64, "acc");
        ads.finish(ads.begin(B), 3, Verdict.BLOCKED);
        check(accessories.equals(ads.finish(held, 2, Verdict.PASS)), "in-flight request changed");
        check(binos.equals(ads.finish(ads.begin(A), 3, Verdict.PASS)), "replacement failed");
        ads.slot.apply(4, Mode.ENFORCE, 64, "bino");
        ads.finish(ads.begin(A), 4, Verdict.BLOCKED);
        ads.slot.apply(5, Mode.OFF, 0, "-");
        check(binos.equals(ads.finish(ads.begin(A), 5, Verdict.PASS)), "withdrawal failed");
        check(ads.rpcCalls == 6, "unexpected number of real RPCs");
    }

    private static void run() throws Exception {
        int port = Integer.parseInt(System.getenv("AD_PORT"));
        long pid = ProcessHandle.current().pid();
        var service = new Thread(() -> {
            try {
                AdService.main(new String[0]);
            } catch (Throwable failure) {
                failure.printStackTrace(System.err);
            }
        }, "fixture-ad-service");
        service.setDaemon(true);
        service.start();

        var channel = ManagedChannelBuilder.forAddress("127.0.0.1", port).usePlaintext().build();
        try {
            var status = HealthGrpc.newBlockingStub(channel).withWaitForReady()
                    .withDeadlineAfter(30, TimeUnit.SECONDS).check(HealthCheckRequest.getDefaultInstance());
            check(status.getStatus() == HealthCheckResponse.ServingStatus.SERVING, "ad unavailable");

            var span = GlobalOpenTelemetry.getTracer("local.ad.fixture").spanBuilder("ad-journey").startSpan();
            try (Scope owner = span.makeCurrent();
                 Scope baggage = Baggage.builder().put("session.id", "local-fixture").build().makeCurrent()) {
                System.out.println("FIXTURE trace_id=" + span.getSpanContext().getTraceId());
                exercise(new Ads(AdServiceGrpc.newBlockingStub(channel)));
            } finally {
                span.end();
            }
            check(service.isAlive() && pid == ProcessHandle.current().pid(), "service interrupted");
            System.out.printf("PASS ad RPC client, JRE %s, PID %d, 6 real getAds calls, 3 local refusals, "
                    + "caller trace preserved, pinned A, B, restore A, withdrawal%n", Runtime.version(), pid);
        } finally {
            channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
    }

    public static void main(String[] args) {
        int status = 0;
        try {
            run();
        } catch (Throwable failure) {
            failure.printStackTrace(System.err);
            status = 1;
        }
        // The upstream application registers its own server shutdown hook.
        System.exit(status);
    }
}

package app.teamy.mover;

import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import javax.net.ssl.SSLException;

/**
 * Pure-Java state machine and bounded retry policy for automatic startup connection
 * to a saved Teamy Mover desktop server.
 */
final class AutoConnectState {
    enum Phase {
        IDLE,
        CONNECTING,
        WAITING_RETRY,
        CONNECTED,
        AUTH_REJECTED
    }

    enum FailureKind {
        AUTH_REJECTED,
        DNS_UNRESOLVED,
        CONNECTION_REFUSED,
        SERVER_STARTING,
        TIMEOUT,
        TLS_ERROR,
        TRANSIENT
    }

    static final class RetryDecision {
        final boolean ignored;
        final boolean shouldRetry;
        final boolean authRejected;
        final long delayMs;
        final FailureKind failureKind;
        final String message;

        private RetryDecision(
                boolean ignored,
                boolean shouldRetry,
                boolean authRejected,
                long delayMs,
                FailureKind failureKind,
                String message) {
            this.ignored = ignored;
            this.shouldRetry = shouldRetry;
            this.authRejected = authRejected;
            this.delayMs = delayMs;
            this.failureKind = failureKind;
            this.message = message;
        }

        static RetryDecision ignore() {
            return new RetryDecision(true, false, false, 0L, null, "");
        }

        static RetryDecision retryAfter(long delayMs, FailureKind kind) {
            return new RetryDecision(false, true, false, delayMs, kind, "");
        }

        static RetryDecision stopForAuth(String message) {
            return new RetryDecision(false, false, true, 0L, FailureKind.AUTH_REJECTED, message);
        }
    }

    /** Bounded exponential retry delays: responsive initially, calm while waiting for desktop. */
    private static final long[] RETRY_DELAYS_MS = {
            1_000L, 1_500L, 2_500L, 4_000L, 6_000L, 8_000L
    };

    private int generation;
    private Phase phase = Phase.IDLE;
    private int attempt;
    private int failedAttempts;
    private FailureKind lastFailure;

    Phase phase() {
        return phase;
    }

    int generation() {
        return generation;
    }

    int attempt() {
        return attempt;
    }

    int failedAttempts() {
        return failedAttempts;
    }

    FailureKind lastFailure() {
        return lastFailure;
    }

    boolean isActive() {
        return phase == Phase.CONNECTING || phase == Phase.WAITING_RETRY;
    }

    /** Begin a fresh auto-connect session, invalidating any previous in-flight generation. */
    int begin() {
        generation++;
        phase = Phase.CONNECTING;
        attempt = 1;
        failedAttempts = 0;
        lastFailure = null;
        return generation;
    }

    /**
     * Advance from `WAITING_RETRY` into the next active `CONNECTING` probe.
     * Returns false if this generation was superseded or is not awaiting retry.
     */
    boolean beginNextAttempt(int expectedGeneration) {
        if (expectedGeneration != generation || phase != Phase.WAITING_RETRY) {
            return false;
        }
        attempt++;
        phase = Phase.CONNECTING;
        return true;
    }

    /** Mark the current generation connected, stopping retries. */
    boolean onConnected(int expectedGeneration) {
        if (expectedGeneration != generation || !isActive()) {
            return false;
        }
        phase = Phase.CONNECTED;
        lastFailure = null;
        return true;
    }

    /** Record an attempt failure and determine whether to retry with bounded backoff or stop for auth. */
    RetryDecision onAttemptFailed(int expectedGeneration, Throwable error) {
        if (expectedGeneration != generation || phase != Phase.CONNECTING) {
            return RetryDecision.ignore();
        }
        FailureKind kind = classifyFailure(error);
        lastFailure = kind;
        if (kind == FailureKind.AUTH_REJECTED) {
            phase = Phase.AUTH_REJECTED;
            String msg = (error != null && error.getMessage() != null && !error.getMessage().trim().isEmpty())
                    ? error.getMessage().trim()
                    : "Desktop rejected the saved transfer token.";
            return RetryDecision.stopForAuth(msg);
        }
        failedAttempts++;
        phase = Phase.WAITING_RETRY;
        return RetryDecision.retryAfter(retryDelayMs(failedAttempts), kind);
    }

    /** Cancel any active auto-connect session (e.g., user tapped Change server or destroyed Activity). */
    int cancel() {
        generation++;
        phase = Phase.IDLE;
        attempt = 0;
        failedAttempts = 0;
        lastFailure = null;
        return generation;
    }

    /** Bounded backoff delay for the Nth consecutive transient failure (1-indexed). */
    static long retryDelayMs(int consecutiveFailures) {
        if (consecutiveFailures <= 1) return RETRY_DELAYS_MS[0];
        int idx = Math.min(consecutiveFailures - 1, RETRY_DELAYS_MS.length - 1);
        return RETRY_DELAYS_MS[idx];
    }

    static FailureKind classifyFailure(Throwable error) {
        if (error == null) return FailureKind.TRANSIENT;
        if (error instanceof MoverApi.AuthRejectedException || error instanceof IllegalArgumentException) {
            return FailureKind.AUTH_REJECTED;
        }
        if (error instanceof MoverApi.HttpStatusException) {
            int code = ((MoverApi.HttpStatusException) error).statusCode;
            if (code == 401 || code == 403) return FailureKind.AUTH_REJECTED;
            if (code == 502 || code == 503 || code == 504) return FailureKind.SERVER_STARTING;
            return FailureKind.TRANSIENT;
        }
        if (error instanceof UnknownHostException) return FailureKind.DNS_UNRESOLVED;
        if (error instanceof ConnectException) return FailureKind.CONNECTION_REFUSED;
        if (error instanceof SocketTimeoutException) return FailureKind.TIMEOUT;
        if (error instanceof SSLException) return FailureKind.TLS_ERROR;
        return FailureKind.TRANSIENT;
    }

    /** Concise primary status text shown next to the connecting spinner. */
    String headline() {
        if (failedAttempts == 0 && attempt <= 1) {
            return "Connecting…";
        }
        return "Waiting for desktop…";
    }

    /**
     * Quiet secondary line shown below the primary status.
     * Deliberately omits raw server URLs and noisy technical error dumps.
     */
    String quietDetail(int queuedShareCount) {
        String reason = "";
        if (failedAttempts > 0 && lastFailure != null) {
            switch (lastFailure) {
                case DNS_UNRESOLVED:
                    reason = "Waiting for Tailscale · retrying automatically";
                    break;
                case CONNECTION_REFUSED:
                case SERVER_STARTING:
                    reason = "Desktop server offline · retrying automatically";
                    break;
                case TIMEOUT:
                    reason = "Desktop not responding yet · retrying automatically";
                    break;
                case TLS_ERROR:
                    reason = "Waiting for secure tunnel · retrying automatically";
                    break;
                default:
                    reason = "Retrying automatically";
                    break;
            }
        }
        if (queuedShareCount <= 0) {
            return reason;
        }
        String shareNote = queuedShareCount + (queuedShareCount == 1 ? " file ready to send" : " files ready to send");
        return reason.isEmpty() ? shareNote : (reason + "\n" + shareNote);
    }
}

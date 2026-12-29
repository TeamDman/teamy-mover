package app.teamy.mover;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.os.Build;
import android.os.SystemClock;
import android.view.View;

/**
 * Calm, low-clutter animated waving dot-grid backdrop rendered behind the startup connecting screen.
 * Performs zero allocations in {@link #onDraw(Canvas)}, pauses cleanly when hidden or backgrounded,
 * and respects Android's global "Remove animations" accessibility setting.
 */
final class WavingDotGridView extends View {
    private static final int BG_COLOR = 0xff10151d;
    private static final int DOT_RGB = 0x0070e7cf;
    private static final float GRID_SPACING_DP = 22.0f;
    private static final float BASE_RADIUS_DP = 1.25f;
    private static final float WAVE_RADIUS_DP = 0.70f;
    private static final float WAVE_AMPLITUDE_DP = 3.4f;
    private static final double PHASE_SPEED_RAD_PER_SEC = 1.15;
    private static final long MAX_FRAME_DELTA_MS = 50L;

    private final Paint dotPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final float spacingPx;
    private final float baseRadiusPx;
    private final float waveRadiusPx;
    private final float amplitudePx;

    private boolean running;
    private long lastFrameUptimeMs;
    private long elapsedMs;

    WavingDotGridView(Context context) {
        super(context);
        float density = context.getResources().getDisplayMetrics().density;
        spacingPx = GRID_SPACING_DP * density;
        baseRadiusPx = BASE_RADIUS_DP * density;
        waveRadiusPx = WAVE_RADIUS_DP * density;
        amplitudePx = WAVE_AMPLITUDE_DP * density;
        dotPaint.setStyle(Paint.Style.FILL);
        setWillNotDraw(false);
    }

    /**
     * Pure deterministic wave sample in `[-1.0, 1.0]` combining a primary diagonal swell
     * with a subtle secondary cross-harmonic for an organic, calm motion.
     */
    static double waveSample(int col, int row, double phaseRad) {
        double primary = Math.sin(col * 0.42 + row * 0.24 - phaseRad);
        double secondary = Math.sin(col * 0.19 - row * 0.37 + phaseRad * 0.65);
        return 0.68 * primary + 0.32 * secondary;
    }

    void startAnimation() {
        if (running) return;
        running = true;
        lastFrameUptimeMs = SystemClock.uptimeMillis();
        if (isAttachedToWindow() && getVisibility() == VISIBLE) {
            postInvalidateOnAnimation();
        }
    }

    void stopAnimation() {
        running = false;
        lastFrameUptimeMs = 0L;
    }

    private static boolean animatorsAllowed() {
        if (Build.VERSION.SDK_INT >= 26) {
            return ValueAnimator.areAnimatorsEnabled();
        }
        return true;
    }

    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        if (running && getVisibility() == VISIBLE) {
            lastFrameUptimeMs = SystemClock.uptimeMillis();
            postInvalidateOnAnimation();
        }
    }

    @Override
    protected void onDetachedFromWindow() {
        stopAnimation();
        super.onDetachedFromWindow();
    }

    @Override
    protected void onWindowVisibilityChanged(int visibility) {
        super.onWindowVisibilityChanged(visibility);
        if (visibility != VISIBLE) {
            lastFrameUptimeMs = 0L;
        } else if (running) {
            lastFrameUptimeMs = SystemClock.uptimeMillis();
            postInvalidateOnAnimation();
        }
    }

    @Override
    protected void onDraw(Canvas canvas) {
        canvas.drawColor(BG_COLOR);
        int width = getWidth();
        int height = getHeight();
        if (width <= 0 || height <= 0 || spacingPx <= 0f) {
            return;
        }

        boolean animate = running && getVisibility() == VISIBLE && animatorsAllowed();
        if (animate) {
            long now = SystemClock.uptimeMillis();
            if (lastFrameUptimeMs > 0L) {
                long delta = Math.max(0L, Math.min(MAX_FRAME_DELTA_MS, now - lastFrameUptimeMs));
                elapsedMs += delta;
            }
            lastFrameUptimeMs = now;
        }

        double phaseRad = (elapsedMs / 1000.0) * PHASE_SPEED_RAD_PER_SEC;
        int cols = Math.max(1, (int) Math.ceil(width / spacingPx) + 1);
        int rows = Math.max(1, (int) Math.ceil(height / spacingPx) + 1);
        float offsetX = (width - (cols - 1) * spacingPx) * 0.5f;
        float offsetY = (height - (rows - 1) * spacingPx) * 0.5f;

        float centerX = width * 0.5f;
        float centerY = height * 0.46f;
        float maxRadius = (float) Math.hypot(centerX, Math.max(centerY, height - centerY));
        if (maxRadius <= 1f) maxRadius = 1f;

        for (int row = 0; row < rows; row++) {
            float baseY = offsetY + row * spacingPx;
            float dyCenter = baseY - centerY;
            for (int col = 0; col < cols; col++) {
                float baseX = offsetX + col * spacingPx;
                double wave = waveSample(col, row, phaseRad);
                double norm = (wave + 1.0) * 0.5; // [0, 1]

                float dxCenter = baseX - centerX;
                float distRatio = (float) Math.hypot(dxCenter, dyCenter) / maxRadius;
                // Gentle radial envelope: calm clearing right behind the center icon, soft edge fade.
                float centerClear = Math.min(1.0f, Math.max(0.28f, (distRatio - 0.08f) * 3.2f));
                float edgeFade = Math.max(0.18f, 1.0f - distRatio * 0.65f);
                float envelope = centerClear * edgeFade;

                int alpha = Math.round((14.0f + (float) norm * 42.0f) * envelope);
                if (alpha < 4) continue;
                if (alpha > 64) alpha = 64;

                float drawY = baseY + (float) (wave * amplitudePx);
                float radius = baseRadiusPx + (float) (norm * waveRadiusPx);

                dotPaint.setColor((alpha << 24) | DOT_RGB);
                canvas.drawCircle(baseX, drawY, radius, dotPaint);
            }
        }

        if (animate) {
            postInvalidateOnAnimation();
        }
    }
}

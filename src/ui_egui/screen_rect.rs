use super::monitor_work_area::MonitorWorkArea;

/// Win32 positions minimized top-level windows near `(-32000, -32000)`.
const ICONIC_SENTINEL_COORDINATE: i32 = -20_000;

/// Windows 11 Aero-snapped windows extend ~7-16 px past `rcWork` on the left, right, and bottom
/// due to the invisible DWM resize border (`SM_CXSIZEFRAME + SM_CXPADDEDBORDER`).
const DWM_BORDER_TOLERANCE_PX: i32 = 16;

/// Small vertical tolerance at the top edge for non-client frame rounding.
const TITLEBAR_TOP_TOLERANCE_PX: i32 = 4;

/// Minimum vertical height needed below `top` so the title bar remains reachable for dragging.
const MIN_GRAB_TITLEBAR_HEIGHT_PX: i32 = 32;

/// Minimum horizontal grab width required on a monitor work area to consider the title bar reachable.
const MIN_GRAB_WIDTH_PX: i32 = 160;

/// Validated non-empty physical-pixel rectangle in Win32 screen coordinates.
///
/// Fields stay private so `right > left` and `bottom > top` holds by construction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ScreenRect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl ScreenRect {
    /// Construct a validated rectangle with strictly positive width and height.
    #[must_use]
    pub(crate) const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Option<Self> {
        if right > left && bottom > top {
            Some(Self {
                left,
                top,
                right,
                bottom,
            })
        } else {
            None
        }
    }

    /// Construct a validated rectangle from an origin and positive dimensions.
    #[must_use]
    pub(crate) const fn from_origin_and_size(
        left: i32,
        top: i32,
        width: i32,
        height: i32,
    ) -> Option<Self> {
        if width <= 0 || height <= 0 {
            return None;
        }
        let Some(right) = left.checked_add(width) else {
            return None;
        };
        let Some(bottom) = top.checked_add(height) else {
            return None;
        };
        Self::new(left, top, right, bottom)
    }

    #[must_use]
    pub(crate) const fn left(self) -> i32 {
        self.left
    }

    #[must_use]
    pub(crate) const fn top(self) -> i32 {
        self.top
    }

    #[must_use]
    pub(crate) const fn right(self) -> i32 {
        self.right
    }

    #[must_use]
    pub(crate) const fn bottom(self) -> i32 {
        self.bottom
    }

    /// Positive width in physical pixels (computed in `i64` to avoid signed overflow).
    #[must_use]
    pub(crate) const fn width_i64(self) -> i64 {
        (self.right as i64) - (self.left as i64)
    }

    /// Positive height in physical pixels (computed in `i64` to avoid signed overflow).
    #[must_use]
    pub(crate) const fn height_i64(self) -> i64 {
        (self.bottom as i64) - (self.top as i64)
    }

    /// Positive width clamped into `i32` for Win32 `SetWindowPos`.
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped into [1, i32::MAX] before narrowing cast"
    )]
    pub(crate) const fn width(self) -> i32 {
        let value = self.width_i64();
        if value > i32::MAX as i64 {
            i32::MAX
        } else {
            value as i32
        }
    }

    /// Positive height clamped into `i32` for Win32 `SetWindowPos`.
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped into [1, i32::MAX] before narrowing cast"
    )]
    pub(crate) const fn height(self) -> i32 {
        let value = self.height_i64();
        if value > i32::MAX as i64 {
            i32::MAX
        } else {
            value as i32
        }
    }

    /// Total area in square physical pixels.
    #[must_use]
    pub(crate) const fn area(self) -> i128 {
        (self.width_i64() as i128) * (self.height_i64() as i128)
    }

    /// Whether this rectangle sits at Win32's offscreen minimized sentinel coordinates.
    #[must_use]
    pub(crate) const fn is_iconic_sentinel(self) -> bool {
        self.left <= ICONIC_SENTINEL_COORDINATE || self.top <= ICONIC_SENTINEL_COORDINATE
    }

    /// Overlapping area in square physical pixels between two rectangles.
    #[must_use]
    pub(crate) const fn intersection_area(self, other: Self) -> i128 {
        let overlap_w = min_i64(self.right as i64, other.right as i64)
            - max_i64(self.left as i64, other.left as i64);
        let overlap_h = min_i64(self.bottom as i64, other.bottom as i64)
            - max_i64(self.top as i64, other.top as i64);
        if overlap_w <= 0 || overlap_h <= 0 {
            0
        } else {
            (overlap_w as i128) * (overlap_h as i128)
        }
    }

    /// Squared Euclidean distance between the closest points of two rectangles (`0` if overlapping).
    #[must_use]
    pub(crate) const fn distance_squared_to(self, other: Self) -> i128 {
        let dx = if (self.right as i64) < (other.left as i64) {
            (other.left as i64) - (self.right as i64)
        } else if (other.right as i64) < (self.left as i64) {
            (self.left as i64) - (other.right as i64)
        } else {
            0
        };
        let dy = if (self.bottom as i64) < (other.top as i64) {
            (other.top as i64) - (self.bottom as i64)
        } else if (other.bottom as i64) < (self.top as i64) {
            (self.top as i64) - (other.bottom as i64)
        } else {
            0
        };
        (dx as i128) * (dx as i128) + (dy as i128) * (dy as i128)
    }

    /// Translate by `(dx, dy)` using checked arithmetic.
    #[must_use]
    pub(crate) const fn offset(self, dx: i32, dy: i32) -> Option<Self> {
        let (Some(left), Some(top), Some(right), Some(bottom)) = (
            self.left.checked_add(dx),
            self.top.checked_add(dy),
            self.right.checked_add(dx),
            self.bottom.checked_add(dy),
        ) else {
            return None;
        };
        Self::new(left, top, right, bottom)
    }

    /// Whether a user can see and grab this window on the currently attached monitors.
    #[must_use]
    pub(crate) fn is_reachable_on_monitors(self, monitors: &[MonitorWorkArea]) -> bool {
        if monitors.is_empty() || self.is_iconic_sentinel() {
            return false;
        }
        let Some(target) = self.best_monitor(monitors) else {
            return false;
        };
        let max_w = target.work.width_i64() + i64::from(DWM_BORDER_TOLERANCE_PX * 2);
        let max_h = target.work.height_i64() + i64::from(DWM_BORDER_TOLERANCE_PX * 2);
        if self.width_i64() > max_w || self.height_i64() > max_h {
            return false;
        }

        let required_grab_w = min_i64(self.width_i64(), i64::from(MIN_GRAB_WIDTH_PX));
        let titlebar_reachable = monitors.iter().any(|monitor| {
            let work = monitor.work;
            let horiz_overlap = min_i64(i64::from(self.right), i64::from(work.right))
                - max_i64(i64::from(self.left), i64::from(work.left));
            let top_ok = i64::from(self.top)
                >= i64::from(work.top) - i64::from(TITLEBAR_TOP_TOLERANCE_PX)
                && i64::from(self.top) + i64::from(MIN_GRAB_TITLEBAR_HEIGHT_PX)
                    <= i64::from(work.bottom);
            horiz_overlap >= required_grab_w && top_ok
        });
        if !titlebar_reachable {
            return false;
        }

        let visible_area: i128 = monitors
            .iter()
            .map(|monitor| self.intersection_area(monitor.work))
            .sum();
        visible_area * 2 >= self.area()
    }

    /// Return a reachable physical rectangle for `monitors`.
    #[must_use]
    pub(crate) fn fit_to_monitors(self, monitors: &[MonitorWorkArea]) -> Option<Self> {
        if monitors.is_empty() {
            return None;
        }
        if self.is_reachable_on_monitors(monitors) {
            return Some(self);
        }

        let target = self.best_monitor(monitors)?;
        let work = target.work;
        let width = min_i64(self.width_i64(), work.width_i64());
        let height = min_i64(self.height_i64(), work.height_i64());
        if width <= 0 || height <= 0 {
            return None;
        }

        let intersects_any = !self.is_iconic_sentinel()
            && monitors
                .iter()
                .any(|monitor| self.intersection_area(monitor.work) > 0);

        let (left_i64, top_i64) = if intersects_any {
            let max_left = i64::from(work.right) - width;
            let max_top = i64::from(work.bottom) - height;
            (
                clamp_i64(i64::from(self.left), i64::from(work.left), max_left),
                clamp_i64(i64::from(self.top), i64::from(work.top), max_top),
            )
        } else {
            let centered_left = i64::from(work.left) + (work.width_i64() - width) / 2;
            let centered_top = i64::from(work.top) + (work.height_i64() - height) / 2;
            (centered_left, centered_top)
        };

        let left = i32::try_from(left_i64).ok()?;
        let top = i32::try_from(top_i64).ok()?;
        let width_i32 = i32::try_from(width).ok()?;
        let height_i32 = i32::try_from(height).ok()?;
        Self::from_origin_and_size(left, top, width_i32, height_i32)
    }

    fn best_monitor(self, monitors: &[MonitorWorkArea]) -> Option<MonitorWorkArea> {
        if monitors.is_empty() {
            return None;
        }
        if self.is_iconic_sentinel() {
            return monitors
                .iter()
                .copied()
                .find(|monitor| monitor.primary)
                .or_else(|| monitors.first().copied());
        }

        if let Some((best, area)) = monitors
            .iter()
            .copied()
            .map(|monitor| (monitor, self.intersection_area(monitor.work)))
            .max_by_key(|(_, area)| *area)
            && area > 0
        {
            return Some(best);
        }

        if let Some((best, area)) = monitors
            .iter()
            .copied()
            .map(|monitor| (monitor, self.intersection_area(monitor.bounds)))
            .max_by_key(|(_, area)| *area)
            && area > 0
        {
            return Some(best);
        }

        monitors
            .iter()
            .copied()
            .min_by_key(|monitor| (self.distance_squared_to(monitor.work), !monitor.primary))
    }
}

const fn min_i64(a: i64, b: i64) -> i64 {
    if a < b { a } else { b }
}

const fn max_i64(a: i64, b: i64) -> i64 {
    if a > b { a } else { b }
}

const fn clamp_i64(value: i64, min: i64, max: i64) -> i64 {
    if value < min {
        min
    } else if value > max {
        max
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(left: i32, top: i32, right: i32, bottom: i32) -> ScreenRect {
        ScreenRect::new(left, top, right, bottom).expect("test rect must be valid")
    }

    #[test]
    fn preserves_snapped_window_and_recovers_offscreen_or_iconic_windows() {
        let monitors = vec![
            MonitorWorkArea {
                bounds: rect(0, 0, 3840, 2160),
                work: rect(320, 0, 3840, 2160),
                primary: true,
            },
            MonitorWorkArea {
                bounds: rect(3840, 838, 5760, 1918),
                work: rect(4000, 838, 5760, 1918),
                primary: false,
            },
        ];

        let snapped = rect(3993, 838, 4884, 1922);
        assert_eq!(snapped.fit_to_monitors(&monitors), Some(snapped));

        let iconic = rect(-32_000, -32_000, -31_686, -31_950);
        assert!(iconic.is_iconic_sentinel());
        let recovered = iconic.fit_to_monitors(&monitors).unwrap();
        assert!(recovered.is_reachable_on_monitors(&monitors));
    }
}

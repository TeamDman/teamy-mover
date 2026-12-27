//! Windows multi-monitor DPI guard, physical-pixel placement, and frame-1 embedded PE icon.

use raw_window_handle::HasWindowHandle;

/// Standard Windows baseline DPI (100% scale).
const BASE_DPI: u32 = 96;

/// Compute the physical minimum inner size in pixels for a given DPI and `egui` zoom factor.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    reason = "bounded logical window dimensions scaled by monitor DPI fit in i32"
)]
pub(crate) fn scaled_min_inner_pixels(
    min_logical: [f32; 2],
    dpi: u32,
    zoom_factor: f32,
) -> (i32, i32) {
    let effective_dpi = if dpi == 0 { BASE_DPI } else { dpi };
    let zoom = if zoom_factor.is_finite() && zoom_factor > 0.0 {
        f64::from(zoom_factor)
    } else {
        1.0
    };
    let scale = (f64::from(effective_dpi) / f64::from(BASE_DPI)) * zoom;
    let width = (f64::from(min_logical[0].max(1.0)) * scale)
        .round()
        .clamp(1.0, 16_384.0) as i32;
    let height = (f64::from(min_logical[1].max(1.0)) * scale)
        .round()
        .clamp(1.0, 16_384.0) as i32;
    (width, height)
}

/// Whether a Win32 `RECT` suggested by `WM_DPICHANGED` has positive dimensions.
#[must_use]
pub(crate) const fn is_valid_suggested_rect(left: i32, top: i32, right: i32, bottom: i32) -> bool {
    right > left && bottom > top
}

#[cfg(windows)]
mod platform {
    use super::BASE_DPI;
    use super::is_valid_suggested_rect;
    use super::scaled_min_inner_pixels;
    use raw_window_handle::HasWindowHandle;
    use raw_window_handle::RawWindowHandle;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Foundation::LPARAM;
    use windows::Win32::Foundation::LRESULT;
    use windows::Win32::Foundation::POINT;
    use windows::Win32::Foundation::RECT;
    use windows::Win32::Foundation::WPARAM;
    use windows::Win32::UI::HiDpi::AdjustWindowRectExForDpi;
    use windows::Win32::UI::HiDpi::GetDpiForWindow;
    use windows::Win32::UI::WindowsAndMessaging::CallWindowProcW;
    use windows::Win32::UI::WindowsAndMessaging::DefWindowProcW;
    use windows::Win32::UI::WindowsAndMessaging::GWL_EXSTYLE;
    use windows::Win32::UI::WindowsAndMessaging::GWL_STYLE;
    use windows::Win32::UI::WindowsAndMessaging::GWLP_WNDPROC;
    use windows::Win32::UI::WindowsAndMessaging::GetMenu;
    use windows::Win32::UI::WindowsAndMessaging::GetWindowLongW;
    use windows::Win32::UI::WindowsAndMessaging::IsIconic;
    use windows::Win32::UI::WindowsAndMessaging::MINMAXINFO;
    use windows::Win32::UI::WindowsAndMessaging::SWP_NOACTIVATE;
    use windows::Win32::UI::WindowsAndMessaging::SWP_NOZORDER;
    use windows::Win32::UI::WindowsAndMessaging::SetWindowLongPtrW;
    use windows::Win32::UI::WindowsAndMessaging::SetWindowPos;
    use windows::Win32::UI::WindowsAndMessaging::WINDOW_EX_STYLE;
    use windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE;
    use windows::Win32::UI::WindowsAndMessaging::WM_DPICHANGED;
    use windows::Win32::UI::WindowsAndMessaging::WM_GETMINMAXINFO;
    use windows::Win32::UI::WindowsAndMessaging::WM_NCDESTROY;
    use windows::Win32::UI::WindowsAndMessaging::WNDPROC;

    #[derive(Clone, Copy)]
    struct SubclassState {
        orig_proc: WNDPROC,
        min_logical: [f32; 2],
        zoom_factor: f32,
        in_dpi_change: bool,
        suppress_dpi_suggested_rect: bool,
        pending_dpi: Option<u32>,
    }

    thread_local! {
        static SUBCLASSES: RefCell<HashMap<isize, SubclassState>> = RefCell::new(HashMap::new());
    }

    /// Lightweight handle for updating `egui` zoom factor on the subclassed root window.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct WindowDpiGuard {
        hwnd_key: Option<isize>,
    }

    impl WindowDpiGuard {
        pub(crate) fn install(
            handle_owner: &impl HasWindowHandle,
            min_logical: [f32; 2],
            zoom_factor: f32,
        ) -> Self {
            let Ok(window_handle) = handle_owner.window_handle() else {
                return Self { hwnd_key: None };
            };
            let RawWindowHandle::Win32(win32) = window_handle.as_raw() else {
                return Self { hwnd_key: None };
            };
            let hwnd_key = win32.hwnd.get();
            let hwnd = HWND(hwnd_key as *mut c_void);
            let proc_addr = (mover_wndproc as *const ()).addr().cast_signed();
            // SAFETY: `hwnd` is a valid Win32 window handle owned by this GUI thread, and
            // `mover_wndproc` matches Win32's `WNDPROC` ABI.
            let prev = unsafe { SetWindowLongPtrW(hwnd, GWLP_WNDPROC, proc_addr) };
            if prev == 0 {
                return Self { hwnd_key: None };
            }
            // SAFETY: Non-zero `GWLP_WNDPROC` returned by `SetWindowLongPtrW` is a valid `WNDPROC`.
            let orig_proc: WNDPROC = unsafe { std::mem::transmute(prev) };
            SUBCLASSES.with(|cell| {
                if let Ok(mut map) = cell.try_borrow_mut() {
                    map.insert(
                        hwnd_key,
                        SubclassState {
                            orig_proc,
                            min_logical,
                            zoom_factor,
                            in_dpi_change: false,
                            suppress_dpi_suggested_rect: false,
                            pending_dpi: None,
                        },
                    );
                }
            });
            Self {
                hwnd_key: Some(hwnd_key),
            }
        }

        pub(crate) const fn hwnd_bits(&self) -> Option<isize> {
            self.hwnd_key
        }

        pub(crate) fn update_zoom_factor(&self, zoom_factor: f32) {
            let Some(hwnd_key) = self.hwnd_key else {
                return;
            };
            SUBCLASSES.with(|cell| {
                if let Ok(mut map) = cell.try_borrow_mut()
                    && let Some(state) = map.get_mut(&hwnd_key)
                {
                    state.zoom_factor = zoom_factor;
                }
            });
        }
    }

    pub(super) struct PlacementRestoreGuard {
        hwnd_key: isize,
        active: bool,
    }

    impl PlacementRestoreGuard {
        fn enter(hwnd_key: isize) -> Self {
            let mut active = false;
            SUBCLASSES.with(|cell| {
                if let Ok(mut map) = cell.try_borrow_mut()
                    && let Some(state) = map.get_mut(&hwnd_key)
                {
                    state.suppress_dpi_suggested_rect = true;
                    active = true;
                }
            });
            Self { hwnd_key, active }
        }
    }

    impl Drop for PlacementRestoreGuard {
        fn drop(&mut self) {
            if !self.active {
                return;
            }
            SUBCLASSES.with(|cell| {
                if let Ok(mut map) = cell.try_borrow_mut()
                    && let Some(state) = map.get_mut(&self.hwnd_key)
                {
                    state.suppress_dpi_suggested_rect = false;
                }
            });
        }
    }

    pub(super) fn enter_placement_restore_guard(hwnd_key: isize) -> PlacementRestoreGuard {
        PlacementRestoreGuard::enter(hwnd_key)
    }

    struct DpiChangeGuard {
        hwnd_key: isize,
    }

    impl Drop for DpiChangeGuard {
        fn drop(&mut self) {
            SUBCLASSES.with(|cell| {
                if let Ok(mut map) = cell.try_borrow_mut()
                    && let Some(state) = map.get_mut(&self.hwnd_key)
                {
                    state.in_dpi_change = false;
                    state.pending_dpi = None;
                }
            });
        }
    }

    unsafe extern "system" fn mover_wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let hwnd_key = hwnd.0 as isize;
        let state_snapshot = SUBCLASSES.with(|cell| {
            cell.try_borrow()
                .ok()
                .and_then(|map| map.get(&hwnd_key).copied())
        });
        let Some(state) = state_snapshot else {
            // SAFETY: Fallback to default Win32 procedure when subclass state is absent.
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        };

        match msg {
            WM_NCDESTROY => {
                SUBCLASSES.with(|cell| {
                    if let Ok(mut map) = cell.try_borrow_mut() {
                        map.remove(&hwnd_key);
                    }
                });
                let orig_addr = state
                    .orig_proc
                    .map_or(0, |proc_fn| (proc_fn as *const ()).addr().cast_signed());
                if orig_addr != 0 {
                    // SAFETY: Restores original `winit` window procedure on destruction.
                    let _ = unsafe { SetWindowLongPtrW(hwnd, GWLP_WNDPROC, orig_addr) };
                }
                call_prev(state.orig_proc, hwnd, msg, wparam, lparam)
            }
            WM_GETMINMAXINFO => {
                let result = call_prev(state.orig_proc, hwnd, msg, wparam, lparam);
                apply_dpi_min_track_size(hwnd, state, lparam);
                result
            }
            WM_DPICHANGED => handle_dpi_changed(hwnd, hwnd_key, state, wparam, lparam),
            _ => call_prev(state.orig_proc, hwnd, msg, wparam, lparam),
        }
    }

    fn call_prev(
        orig_proc: WNDPROC,
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        // SAFETY: `orig_proc` was returned by `SetWindowLongPtrW(GWLP_WNDPROC)` for `hwnd`.
        unsafe { CallWindowProcW(orig_proc, hwnd, msg, wparam, lparam) }
    }

    fn apply_dpi_min_track_size(hwnd: HWND, state: SubclassState, lparam: LPARAM) {
        if lparam.0 == 0 {
            return;
        }
        let dpi = state.pending_dpi.unwrap_or_else(|| {
            // SAFETY: `hwnd` is the live window receiving `WM_GETMINMAXINFO`.
            let reported = unsafe { GetDpiForWindow(hwnd) };
            if reported == 0 { BASE_DPI } else { reported }
        });
        let (min_w, min_h) = scaled_min_inner_pixels(state.min_logical, dpi, state.zoom_factor);
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: min_w,
            bottom: min_h,
        };
        // SAFETY: Querying standard style flags on the live window handle.
        let style = WINDOW_STYLE(unsafe { GetWindowLongW(hwnd, GWL_STYLE) }.cast_unsigned());
        // SAFETY: Querying extended style flags on the live window handle.
        let ex_style =
            WINDOW_EX_STYLE(unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) }.cast_unsigned());
        // SAFETY: Checking whether the window has a Win32 menu bar.
        let has_menu = !unsafe { GetMenu(hwnd) }.is_invalid();
        // SAFETY: `rect` is a valid stack `RECT` adjusted in place for the live DPI frame.
        let adjusted =
            unsafe { AdjustWindowRectExForDpi(&raw mut rect, style, has_menu, ex_style, dpi) };
        if adjusted.is_ok() {
            let mmi_ptr = lparam.0 as *mut MINMAXINFO;
            // SAFETY: Windows guarantees `lparam` in `WM_GETMINMAXINFO` points to a writable `MINMAXINFO`.
            unsafe {
                (*mmi_ptr).ptMinTrackSize = POINT {
                    x: rect.right - rect.left,
                    y: rect.bottom - rect.top,
                };
            }
        }
    }

    fn handle_dpi_changed(
        hwnd: HWND,
        hwnd_key: isize,
        state: SubclassState,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if state.in_dpi_change {
            return LRESULT(0);
        }
        let new_dpi = u32::try_from(wparam.0 & 0xFFFF).unwrap_or(BASE_DPI);
        let suggested = if lparam.0 == 0 {
            None
        } else {
            let rect_ptr = lparam.0 as *const RECT;
            // SAFETY: Windows guarantees `lparam` in `WM_DPICHANGED` points to a valid `RECT`.
            let rect = unsafe { *rect_ptr };
            is_valid_suggested_rect(rect.left, rect.top, rect.right, rect.bottom).then_some(rect)
        };

        SUBCLASSES.with(|cell| {
            if let Ok(mut map) = cell.try_borrow_mut()
                && let Some(entry) = map.get_mut(&hwnd_key)
            {
                entry.in_dpi_change = true;
                entry.pending_dpi = (new_dpi > 0).then_some(new_dpi);
            }
        });
        let _guard = DpiChangeGuard { hwnd_key };

        let _ = call_prev(state.orig_proc, hwnd, WM_DPICHANGED, wparam, lparam);

        // SAFETY: Querying whether the live window is minimized before applying `suggested_rect`.
        let minimized = unsafe { IsIconic(hwnd) }.as_bool();
        if !minimized
            && !state.suppress_dpi_suggested_rect
            && let Some(rect) = suggested
        {
            // SAFETY: Applies the exact outer rectangle Windows supplied in `WM_DPICHANGED`.
            let _ = unsafe {
                SetWindowPos(
                    hwnd,
                    None,
                    rect.left,
                    rect.top,
                    rect.right - rect.left,
                    rect.bottom - rect.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                )
            };
        }
        LRESULT(0)
    }
}

#[cfg(not(windows))]
mod platform {
    use raw_window_handle::HasWindowHandle;

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct WindowDpiGuard;

    impl WindowDpiGuard {
        pub(crate) const fn hwnd_bits(&self) -> Option<isize> {
            None
        }

        pub(crate) fn install(
            _handle_owner: &impl HasWindowHandle,
            _min_logical: [f32; 2],
            _zoom_factor: f32,
        ) -> Self {
            Self
        }

        pub(crate) fn update_zoom_factor(&self, _zoom_factor: f32) {}
    }
}

pub(crate) use platform::WindowDpiGuard;

/// Install the platform multi-monitor DPI guard on the root window.
#[must_use]
pub(crate) fn install_dpi_guard(
    handle_owner: &impl HasWindowHandle,
    min_logical: [f32; 2],
    zoom_factor: f32,
) -> WindowDpiGuard {
    WindowDpiGuard::install(handle_owner, min_logical, zoom_factor)
}

/// Apply the executable's embedded `main_icon` PE resource to both `ICON_BIG` (`SM_CXICON`)
/// and `ICON_SMALL` (`SM_CXSMICON`) before frame 1 paints.
#[cfg(windows)]
pub(crate) fn apply_embedded_window_icon(cc: &eframe::CreationContext<'_>) -> eyre::Result<()> {
    use raw_window_handle::RawWindowHandle;
    use std::ffi::c_void;
    use windows::Win32::Foundation::HINSTANCE;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Foundation::LPARAM;
    use windows::Win32::Foundation::WPARAM;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::GetSystemMetrics;
    use windows::Win32::UI::WindowsAndMessaging::ICON_BIG;
    use windows::Win32::UI::WindowsAndMessaging::ICON_SMALL;
    use windows::Win32::UI::WindowsAndMessaging::IMAGE_ICON;
    use windows::Win32::UI::WindowsAndMessaging::LR_SHARED;
    use windows::Win32::UI::WindowsAndMessaging::LoadImageW;
    use windows::Win32::UI::WindowsAndMessaging::SM_CXICON;
    use windows::Win32::UI::WindowsAndMessaging::SM_CXSMICON;
    use windows::Win32::UI::WindowsAndMessaging::SM_CYICON;
    use windows::Win32::UI::WindowsAndMessaging::SM_CYSMICON;
    use windows::Win32::UI::WindowsAndMessaging::SendMessageW;
    use windows::Win32::UI::WindowsAndMessaging::WM_SETICON;
    use windows::core::w;

    let RawWindowHandle::Win32(window) = cc.window_handle()?.as_raw() else {
        return Err(eyre::eyre!("expected a Win32 window handle"));
    };
    let hwnd = HWND(window.hwnd.get() as *mut c_void);
    // SAFETY: Querying the current executable module handle has no preconditions.
    let module = unsafe { GetModuleHandleW(None) }?;

    // SAFETY: Querying standard large icon width metric.
    let big_width = unsafe { GetSystemMetrics(SM_CXICON) };
    // SAFETY: Querying standard large icon height metric.
    let big_height = unsafe { GetSystemMetrics(SM_CYICON) };
    // SAFETY: Loading shared embedded `main_icon` resource owned by Windows for module lifetime.
    let big_icon = unsafe {
        LoadImageW(
            Some(HINSTANCE(module.0)),
            w!("main_icon"),
            IMAGE_ICON,
            big_width,
            big_height,
            LR_SHARED,
        )
    }?;

    // SAFETY: Querying standard small icon width metric.
    let small_width = unsafe { GetSystemMetrics(SM_CXSMICON) };
    // SAFETY: Querying standard small icon height metric.
    let small_height = unsafe { GetSystemMetrics(SM_CYSMICON) };
    // SAFETY: Loading shared embedded `main_icon` resource at small caption metric.
    let small_icon = unsafe {
        LoadImageW(
            Some(HINSTANCE(module.0)),
            w!("main_icon"),
            IMAGE_ICON,
            small_width,
            small_height,
            LR_SHARED,
        )
    }?;

    // SAFETY: Sends `WM_SETICON(ICON_BIG)` with a shared `HICON` to our root window.
    let _ = unsafe {
        SendMessageW(
            hwnd,
            WM_SETICON,
            Some(WPARAM(ICON_BIG as usize)),
            Some(LPARAM(big_icon.0 as isize)),
        )
    };
    // SAFETY: Sends `WM_SETICON(ICON_SMALL)` with a shared `HICON` to our root window.
    let _ = unsafe {
        SendMessageW(
            hwnd,
            WM_SETICON,
            Some(WPARAM(ICON_SMALL as usize)),
            Some(LPARAM(small_icon.0 as isize)),
        )
    };
    Ok(())
}

/// Enumerate all attached displays and their physical-pixel work areas.
#[cfg(windows)]
#[must_use]
pub(crate) fn enumerate_monitor_work_areas() -> Vec<super::monitor_work_area::MonitorWorkArea> {
    use super::monitor_work_area::MonitorWorkArea;
    use super::screen_rect::ScreenRect;
    use windows::Win32::Foundation::LPARAM;
    use windows::Win32::Foundation::RECT;
    use windows::Win32::Graphics::Gdi::EnumDisplayMonitors;
    use windows::Win32::Graphics::Gdi::GetMonitorInfoW;
    use windows::Win32::Graphics::Gdi::HDC;
    use windows::Win32::Graphics::Gdi::HMONITOR;
    use windows::Win32::Graphics::Gdi::MONITORINFO;
    use windows::Win32::UI::WindowsAndMessaging::MONITORINFOF_PRIMARY;
    use windows::core::BOOL;

    unsafe extern "system" fn collect(
        monitor: HMONITOR,
        _hdc: HDC,
        _clip: *mut RECT,
        lparam: LPARAM,
    ) -> BOOL {
        // SAFETY: `lparam` points to the live stack `Vec<MonitorWorkArea>` during `EnumDisplayMonitors`.
        let list = unsafe { &mut *(lparam.0 as *mut Vec<MonitorWorkArea>) };
        let Ok(cb_size) = u32::try_from(size_of::<MONITORINFO>()) else {
            return BOOL(1);
        };
        let mut info = MONITORINFO {
            cbSize: cb_size,
            ..Default::default()
        };
        // SAFETY: `monitor` was enumerated by Windows and `info` has `cbSize` set.
        if !unsafe { GetMonitorInfoW(monitor, &raw mut info) }.as_bool() {
            return BOOL(1);
        }
        let Some(bounds) = ScreenRect::new(
            info.rcMonitor.left,
            info.rcMonitor.top,
            info.rcMonitor.right,
            info.rcMonitor.bottom,
        ) else {
            return BOOL(1);
        };
        let Some(work) = ScreenRect::new(
            info.rcWork.left,
            info.rcWork.top,
            info.rcWork.right,
            info.rcWork.bottom,
        ) else {
            return BOOL(1);
        };
        list.push(MonitorWorkArea {
            bounds,
            work,
            primary: (info.dwFlags & MONITORINFOF_PRIMARY) != 0,
        });
        BOOL(1)
    }

    let mut monitors = Vec::new();
    let ptr = (&raw mut monitors) as isize;
    // SAFETY: `collect` only mutates `monitors` synchronously during `EnumDisplayMonitors`.
    let _ = unsafe { EnumDisplayMonitors(None, None, Some(collect), LPARAM(ptr)) };
    monitors
}

/// Capture the current physical-pixel placement of a visible, non-minimized window.
#[cfg(windows)]
#[must_use]
pub(crate) fn capture_window_placement(
    hwnd_bits: isize,
    fallback_normal_rect: Option<super::screen_rect::ScreenRect>,
) -> Option<super::window_placement::WindowPlacement> {
    use super::screen_rect::ScreenRect;
    use super::window_placement::WindowPlacement;
    use std::ffi::c_void;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::WindowsAndMessaging::GetWindowPlacement;
    use windows::Win32::UI::WindowsAndMessaging::GetWindowRect;
    use windows::Win32::UI::WindowsAndMessaging::IsIconic;
    use windows::Win32::UI::WindowsAndMessaging::IsWindowVisible;
    use windows::Win32::UI::WindowsAndMessaging::IsZoomed;
    use windows::Win32::UI::WindowsAndMessaging::WINDOWPLACEMENT;

    let hwnd = HWND(hwnd_bits as *mut c_void);
    // SAFETY: Querying visibility of our live root HWND.
    if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
        return None;
    }
    // SAFETY: Querying minimized state of our live root HWND.
    if unsafe { IsIconic(hwnd) }.as_bool() {
        return None;
    }
    // SAFETY: Querying maximized state of our live root HWND.
    let maximized = unsafe { IsZoomed(hwnd) }.as_bool();
    let normal_rect = if maximized {
        fallback_normal_rect.or_else(|| {
            let cb_size = u32::try_from(size_of::<WINDOWPLACEMENT>()).ok()?;
            let mut placement = WINDOWPLACEMENT {
                length: cb_size,
                ..Default::default()
            };
            // SAFETY: `placement` has `length` initialized to its struct size.
            unsafe { GetWindowPlacement(hwnd, &raw mut placement) }.ok()?;
            let workspace_rect = ScreenRect::new(
                placement.rcNormalPosition.left,
                placement.rcNormalPosition.top,
                placement.rcNormalPosition.right,
                placement.rcNormalPosition.bottom,
            )?;
            let monitors = enumerate_monitor_work_areas();
            let (dx, dy) =
                monitors
                    .iter()
                    .find(|monitor| monitor.primary)
                    .map_or((0, 0), |primary| {
                        (
                            primary.work.left() - primary.bounds.left(),
                            primary.work.top() - primary.bounds.top(),
                        )
                    });
            workspace_rect.offset(dx, dy)
        })?
    } else {
        let mut rect = RECT::default();
        // SAFETY: `rect` is an initialized writable output buffer for our live HWND.
        unsafe { GetWindowRect(hwnd, &raw mut rect) }.ok()?;
        ScreenRect::new(rect.left, rect.top, rect.right, rect.bottom)?
    };
    WindowPlacement::new(normal_rect, maximized)
}

/// Move and size `hwnd_bits` to an exact physical-pixel outer rectangle using a two-step settle.
#[cfg(windows)]
pub(crate) fn apply_window_rect(
    hwnd_bits: isize,
    target: super::screen_rect::ScreenRect,
) -> eyre::Result<()> {
    use super::screen_rect::ScreenRect;
    use std::ffi::c_void;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::WindowsAndMessaging::GetWindowRect;
    use windows::Win32::UI::WindowsAndMessaging::SWP_NOACTIVATE;
    use windows::Win32::UI::WindowsAndMessaging::SWP_NOZORDER;
    use windows::Win32::UI::WindowsAndMessaging::SetWindowPos;

    let hwnd = HWND(hwnd_bits as *mut c_void);
    let _restore_guard = platform::enter_placement_restore_guard(hwnd_bits);
    // SAFETY: Positioning our root window in physical screen coordinates.
    unsafe {
        SetWindowPos(
            hwnd,
            None,
            target.left(),
            target.top(),
            target.width(),
            target.height(),
            SWP_NOZORDER | SWP_NOACTIVATE,
        )
    }?;
    let mut observed = RECT::default();
    // SAFETY: `observed` is an initialized writable output buffer for `hwnd`.
    if unsafe { GetWindowRect(hwnd, &raw mut observed) }.is_ok()
        && ScreenRect::new(observed.left, observed.top, observed.right, observed.bottom)
            != Some(target)
    {
        // SAFETY: Re-applying exact physical dimensions after a cross-DPI transition.
        unsafe {
            SetWindowPos(
                hwnd,
                None,
                target.left(),
                target.top(),
                target.width(),
                target.height(),
                SWP_NOZORDER | SWP_NOACTIVATE,
            )
        }?;
    }
    Ok(())
}

/// Restore initial saved placement (clamped to current displays) before the window paints.
#[cfg(windows)]
pub(crate) fn restore_initial_window_placement(
    hwnd_bits: isize,
    saved: Option<&super::window_placement::WindowPlacement>,
) -> eyre::Result<bool> {
    let Some(saved) = saved else {
        let _ = ensure_window_on_screen(hwnd_bits)?;
        return Ok(false);
    };
    let monitors = enumerate_monitor_work_areas();
    let Some(target) = saved.normal_rect().fit_to_monitors(&monitors) else {
        return Err(eyre::eyre!(
            "No display available to restore window placement"
        ));
    };
    apply_window_rect(hwnd_bits, target)?;
    Ok(saved.maximized())
}

/// Ensure a non-minimized window is reachable on an attached display's work area.
#[cfg(windows)]
pub(crate) fn ensure_window_on_screen(hwnd_bits: isize) -> eyre::Result<bool> {
    use super::screen_rect::ScreenRect;
    use std::ffi::c_void;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::WindowsAndMessaging::GetWindowRect;
    use windows::Win32::UI::WindowsAndMessaging::IsIconic;

    let hwnd = HWND(hwnd_bits as *mut c_void);
    // SAFETY: Checking iconic state of our root HWND.
    if unsafe { IsIconic(hwnd) }.as_bool() {
        return Ok(false);
    }
    let mut rect = RECT::default();
    // SAFETY: `rect` is an initialized writable output buffer for `hwnd`.
    unsafe { GetWindowRect(hwnd, &raw mut rect) }?;
    let Some(current) = ScreenRect::new(rect.left, rect.top, rect.right, rect.bottom) else {
        return Ok(false);
    };
    let monitors = enumerate_monitor_work_areas();
    let Some(target) = current.fit_to_monitors(&monitors) else {
        return Err(eyre::eyre!(
            "No display available for offscreen window recovery"
        ));
    };
    if target == current {
        return Ok(false);
    }
    apply_window_rect(hwnd_bits, target)?;
    Ok(true)
}

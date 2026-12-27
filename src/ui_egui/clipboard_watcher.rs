//! Event-driven Windows clipboard change listener (`AddClipboardFormatListener` / `WM_CLIPBOARDUPDATE`).

use super::clipboard_worker_command::ClipboardWorkerCommand;
use std::sync::mpsc::Sender;

/// Background message-only Win32 window listening for `WM_CLIPBOARDUPDATE` events without polling.
pub(crate) struct ClipboardWatcher {
    #[cfg(windows)]
    inner: Option<platform::Win32ClipboardWatcher>,
}

impl std::fmt::Debug for ClipboardWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardWatcher").finish_non_exhaustive()
    }
}

impl ClipboardWatcher {
    /// Start the event-driven clipboard watcher thread.
    #[must_use]
    pub(crate) fn start(worker_tx: Sender<ClipboardWorkerCommand>) -> Self {
        #[cfg(windows)]
        {
            Self {
                inner: platform::Win32ClipboardWatcher::start(worker_tx),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = worker_tx;
            Self {}
        }
    }

    /// Unregister the Win32 clipboard listener and join the watcher thread cleanly.
    pub(crate) fn shutdown(&mut self) {
        #[cfg(windows)]
        if let Some(mut inner) = self.inner.take() {
            inner.shutdown();
        }
    }
}

impl Drop for ClipboardWatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(windows)]
mod platform {
    use super::ClipboardWorkerCommand;
    use std::ffi::c_void;
    use std::sync::mpsc::Sender;
    use std::sync::mpsc::SyncSender;
    use std::sync::mpsc::sync_channel;
    use std::thread;
    use std::thread::JoinHandle;
    use tracing::warn;
    use windows::Win32::Foundation::HINSTANCE;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Foundation::LPARAM;
    use windows::Win32::Foundation::LRESULT;
    use windows::Win32::Foundation::WPARAM;
    use windows::Win32::System::DataExchange::AddClipboardFormatListener;
    use windows::Win32::System::DataExchange::RemoveClipboardFormatListener;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW;
    use windows::Win32::UI::WindowsAndMessaging::CreateWindowExW;
    use windows::Win32::UI::WindowsAndMessaging::DefWindowProcW;
    use windows::Win32::UI::WindowsAndMessaging::DestroyWindow;
    use windows::Win32::UI::WindowsAndMessaging::DispatchMessageW;
    use windows::Win32::UI::WindowsAndMessaging::GWLP_USERDATA;
    use windows::Win32::UI::WindowsAndMessaging::GetMessageW;
    use windows::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW;
    use windows::Win32::UI::WindowsAndMessaging::HWND_MESSAGE;
    use windows::Win32::UI::WindowsAndMessaging::MSG;
    use windows::Win32::UI::WindowsAndMessaging::PostMessageW;
    use windows::Win32::UI::WindowsAndMessaging::PostQuitMessage;
    use windows::Win32::UI::WindowsAndMessaging::RegisterClassW;
    use windows::Win32::UI::WindowsAndMessaging::SetWindowLongPtrW;
    use windows::Win32::UI::WindowsAndMessaging::TranslateMessage;
    use windows::Win32::UI::WindowsAndMessaging::WINDOW_EX_STYLE;
    use windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE;
    use windows::Win32::UI::WindowsAndMessaging::WM_CLIPBOARDUPDATE;
    use windows::Win32::UI::WindowsAndMessaging::WM_CLOSE;
    use windows::Win32::UI::WindowsAndMessaging::WM_CREATE;
    use windows::Win32::UI::WindowsAndMessaging::WM_DESTROY;
    use windows::Win32::UI::WindowsAndMessaging::WM_NCCREATE;
    use windows::Win32::UI::WindowsAndMessaging::WM_NCDESTROY;
    use windows::Win32::UI::WindowsAndMessaging::WNDCLASSW;
    use windows::core::w;

    struct WatcherWindowState {
        worker_tx: Sender<ClipboardWorkerCommand>,
        listener_registered: bool,
    }

    pub(super) struct Win32ClipboardWatcher {
        hwnd_bits: isize,
        thread: Option<JoinHandle<()>>,
    }

    impl Win32ClipboardWatcher {
        pub(super) fn start(worker_tx: Sender<ClipboardWorkerCommand>) -> Option<Self> {
            let (ready_tx, ready_rx) = sync_channel::<Result<isize, String>>(1);
            let thread = thread::Builder::new()
                .name("teamy-mover-clipboard-watcher".to_owned())
                .spawn(move || {
                    if let Err(error) = run_watcher_loop(worker_tx, &ready_tx) {
                        let _ = ready_tx.send(Err(error));
                    }
                })
                .ok()?;

            match ready_rx.recv() {
                Ok(Ok(hwnd_bits)) => Some(Self {
                    hwnd_bits,
                    thread: Some(thread),
                }),
                Ok(Err(error)) => {
                    warn!(%error, "Clipboard watcher thread failed to initialize");
                    let _ = thread.join();
                    None
                }
                Err(_) => {
                    let _ = thread.join();
                    None
                }
            }
        }

        pub(super) fn shutdown(&mut self) {
            if self.hwnd_bits != 0 {
                let hwnd = HWND(self.hwnd_bits as *mut c_void);
                // SAFETY: Posting `WM_CLOSE` to our message-only watcher window wakes `GetMessageW`.
                let _ = unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) };
                self.hwnd_bits = 0;
            }
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }

    fn run_watcher_loop(
        worker_tx: Sender<ClipboardWorkerCommand>,
        ready_tx: &SyncSender<Result<isize, String>>,
    ) -> Result<(), String> {
        // SAFETY: Querying the current executable module handle has no preconditions.
        let module = unsafe { GetModuleHandleW(None) }
            .map_err(|err| format!("GetModuleHandleW failed: {err}"))?;
        let class_name = w!("TeamyMoverClipboardWatcher");
        let wnd_class = WNDCLASSW {
            lpfnWndProc: Some(watcher_wndproc),
            hInstance: HINSTANCE(module.0),
            lpszClassName: class_name,
            ..Default::default()
        };
        // SAFETY: Registers a simple message-only window class (benign if already registered).
        let _ = unsafe { RegisterClassW(&raw const wnd_class) };

        let boxed = Box::new(WatcherWindowState {
            worker_tx,
            listener_registered: false,
        });
        let raw_state = Box::into_raw(boxed);

        // SAFETY: Creates a hidden `HWND_MESSAGE` window passing ownership of `raw_state` to `WM_NCCREATE`.
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class_name,
                w!("Teamy Mover Clipboard Watcher"),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                Some(HWND_MESSAGE),
                None,
                Some(HINSTANCE(module.0)),
                Some(raw_state.cast::<c_void>()),
            )
        };
        let hwnd = match hwnd {
            Ok(handle) => handle,
            Err(err) => {
                // SAFETY: `CreateWindowExW` failed so `WM_NCDESTROY` will not run; reclaim `raw_state`.
                let _ = unsafe { Box::from_raw(raw_state) };
                return Err(format!("CreateWindowExW failed: {err}"));
            }
        };

        let _ = ready_tx.send(Ok(hwnd.0 as isize));

        let mut msg = MSG::default();
        loop {
            // SAFETY: Standard Win32 message loop for this thread's message-only window.
            let status = unsafe { GetMessageW(&raw mut msg, None, 0, 0) }.0;
            if status <= 0 {
                break;
            }
            // SAFETY: Translates queued messages for this thread.
            let _ = unsafe { TranslateMessage(&raw const msg) };
            // SAFETY: Dispatches message to `watcher_wndproc`.
            let _ = unsafe { DispatchMessageW(&raw const msg) };
        }
        Ok(())
    }

    unsafe extern "system" fn watcher_wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_NCCREATE {
            let create = lparam.0 as *const CREATESTRUCTW;
            if !create.is_null() {
                // SAFETY: `lparam` in `WM_NCCREATE` points to a valid `CREATESTRUCTW`.
                let state_ptr = unsafe { (*create).lpCreateParams };
                // SAFETY: Stores our `WatcherWindowState` pointer in `GWLP_USERDATA`.
                let _ = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize) };
            }
            // SAFETY: Continues default non-client window creation.
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }

        // SAFETY: Reads back the `WatcherWindowState` pointer stored in `GWLP_USERDATA`.
        let state_ptr =
            unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut WatcherWindowState;

        match msg {
            WM_CREATE => {
                if !state_ptr.is_null() {
                    // SAFETY: Registers this message-only window for `WM_CLIPBOARDUPDATE` events.
                    let ok = unsafe { AddClipboardFormatListener(hwnd) }.is_ok();
                    // SAFETY: `state_ptr` is valid until `WM_NCDESTROY` on this single message thread.
                    unsafe {
                        (*state_ptr).listener_registered = ok;
                    }
                }
                LRESULT(0)
            }
            WM_CLIPBOARDUPDATE => {
                if !state_ptr.is_null() {
                    // SAFETY: `state_ptr` is valid on this thread until `WM_NCDESTROY`.
                    let state = unsafe { &*state_ptr };
                    let _ = state
                        .worker_tx
                        .send(ClipboardWorkerCommand::ClipboardChanged);
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                // SAFETY: Destroys this watcher window cleanly, triggering `WM_DESTROY`.
                let _ = unsafe { DestroyWindow(hwnd) };
                LRESULT(0)
            }
            WM_DESTROY => {
                if !state_ptr.is_null() {
                    // SAFETY: `state_ptr` is valid until `WM_NCDESTROY` on this thread.
                    let registered = unsafe { (*state_ptr).listener_registered };
                    if registered {
                        // SAFETY: Balances `AddClipboardFormatListener` registered in `WM_CREATE`.
                        let _ = unsafe { RemoveClipboardFormatListener(hwnd) };
                    }
                }
                // SAFETY: Ends the message loop for this dedicated watcher thread.
                unsafe { PostQuitMessage(0) };
                LRESULT(0)
            }
            WM_NCDESTROY => {
                if !state_ptr.is_null() {
                    // SAFETY: Clears user data before dropping the boxed state.
                    let _ = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) };
                    // SAFETY: Reclaims the `Box<WatcherWindowState>` allocated in `run_watcher_loop`.
                    let _ = unsafe { Box::from_raw(state_ptr) };
                }
                // SAFETY: Completes non-client destruction.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            _ => {
                // SAFETY: Delegates unhandled messages to the default Win32 procedure.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
    }
}

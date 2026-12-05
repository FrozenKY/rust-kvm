//! Shared event channel for forwarding live logs & status from Server/Client to the GUI (or stdout in CLI mode).

use std::sync::mpsc;
use crate::win32;

#[derive(Debug, Clone)]
pub enum UiEvent {
    Log(String),
    Status { text: String, level: StatusLevel },
    WakeTargetLearned { macs: Vec<[u8; 6]>, ip: String },
    BlankScreenChanged(bool),
    DevicesChanged,
    /// Host received a new reverse-control request requiring interactive user approval.
    #[allow(dead_code)]
    ReverseApprovalRequested {
        request_id: u32,
        requester_id: String,
        requester_name: String,
        requester_peer: String,
        is_wan: bool,
        mode: u8,
        timeout_sec: u32,
    },
    /// Reverse-control state machine transitioned (`idle` / `pending` / `active` / `cursor_loc` / `secure_desk`).
    #[allow(dead_code)]
    ReverseStateChanged,
    Stopped(Option<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusLevel {
    Idle,
    Waiting,
    Connected,
    Controlling,
    Error,
    Reverse,
}

#[derive(Clone)]
pub struct EventSink {
    tx: Option<mpsc::Sender<UiEvent>>,
    notify_hwnd: isize,
    notify_msg: u32,
}

impl EventSink {
    pub fn cli() -> Self {
        Self {
            tx: None,
            notify_hwnd: 0,
            notify_msg: 0,
        }
    }

    pub fn gui(tx: mpsc::Sender<UiEvent>, notify_hwnd: isize, notify_msg: u32) -> Self {
        Self {
            tx: Some(tx),
            notify_hwnd,
            notify_msg,
        }
    }

    fn emit(&self, ev: UiEvent) {
        if let Some(ref tx) = self.tx {
            let _ = tx.send(ev);
            if self.notify_hwnd != 0 {
                unsafe {
                    let _ = win32::PostMessageW(self.notify_hwnd, self.notify_msg, 0, 0);
                }
            }
        }
    }

    pub fn log(&self, msg: impl Into<String>) {
        let msg = msg.into();
        if self.tx.is_some() {
            self.emit(UiEvent::Log(msg));
        } else {
            println!("{msg}");
        }
    }

    pub fn status(&self, text: impl Into<String>, level: StatusLevel) {
        if self.tx.is_some() {
            self.emit(UiEvent::Status {
                text: text.into(),
                level,
            });
        }
    }

    pub fn wake_target_learned(&self, macs: Vec<[u8; 6]>, ip: impl Into<String>) {
        if self.tx.is_some() {
            self.emit(UiEvent::WakeTargetLearned {
                macs,
                ip: ip.into(),
            });
        }
    }

    pub fn blank_screen_changed(&self, enabled: bool) {
        if self.tx.is_some() {
            self.emit(UiEvent::BlankScreenChanged(enabled));
        }
    }

    pub fn devices_changed(&self) {
        if self.tx.is_some() {
            self.emit(UiEvent::DevicesChanged);
        }
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn reverse_approval_requested(
        &self,
        request_id: u32,
        requester_id: impl Into<String>,
        requester_name: impl Into<String>,
        requester_peer: impl Into<String>,
        is_wan: bool,
        mode: u8,
        timeout_sec: u32,
    ) {
        if self.tx.is_some() {
            self.emit(UiEvent::ReverseApprovalRequested {
                request_id,
                requester_id: requester_id.into(),
                requester_name: requester_name.into(),
                requester_peer: requester_peer.into(),
                is_wan,
                mode,
                timeout_sec,
            });
        }
    }

    #[allow(dead_code)]
    pub fn reverse_state_changed(&self) {
        if self.tx.is_some() {
            self.emit(UiEvent::ReverseStateChanged);
        }
    }

    pub fn stopped(&self, err: Option<String>) {
        if self.tx.is_some() {
            self.emit(UiEvent::Stopped(err));
        }
    }
}

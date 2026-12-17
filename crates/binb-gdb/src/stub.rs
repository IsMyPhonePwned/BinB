//! GDB Remote Serial Protocol stub (ported from elfbrowser).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use binb_exec::ExitReason;

use crate::hexutil::le_hex;
use crate::target::GdbTarget;

/// Start a GDB server that listens on `addr` (e.g. `"127.0.0.1:1234"`)
/// and drives the given target until detach/kill/disconnect.
pub fn run_gdb_server<T: GdbTarget>(
    target: &mut T,
    addr: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind(addr)?;
    let bound = listener.local_addr()?;
    eprintln!("GDB server listening on {bound}");
    eprintln!("Connect with: gdb -ex 'target remote {bound}'");
    let port = bound.port();
    eprintln!("         or:  lldb -o 'gdb-remote {port}'");

    let (stream, peer) = listener.accept()?;
    eprintln!("GDB client connected from {peer}");

    run_gdb_session(target, stream)?;

    eprintln!("GDB session ended.");
    Ok(())
}

/// Drive one GDB RSP session on an already-connected stream.
pub fn run_gdb_session<T: GdbTarget>(
    target: &mut T,
    stream: TcpStream,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut stub = GdbStub::new(stream);
    stub.run(target)
}

struct GdbStub {
    stream: TcpStream,
    no_ack: bool,
    /// Reason we last stopped (for '?' query).
    last_signal: u8,
}

impl GdbStub {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            no_ack: false,
            last_signal: 5, // SIGTRAP
        }
    }

    fn run<T: GdbTarget>(
        &mut self,
        target: &mut T,
    ) -> Result<(), Box<dyn std::error::Error>> {
        loop {
            let pkt = match self.recv_packet() {
                Some(p) => p,
                None => {
                    log::debug!("GDB: client disconnected");
                    break;
                }
            };

            log::debug!("GDB <- {pkt}");

            let switch_to_no_ack = pkt == "QStartNoAckMode";
            let response = self.handle_command(&pkt, target)?;

            if let Some(resp) = response {
                log::debug!("GDB -> {resp}");
                self.send_packet(&resp);
            }

            if switch_to_no_ack {
                self.no_ack = true;
                log::debug!("GDB: no-ack mode enabled");
            }

            if pkt == "D" || pkt == "k" {
                break;
            }
        }
        Ok(())
    }

    fn recv_packet(&mut self) -> Option<String> {
        let mut buf = [0u8; 1];

        loop {
            match self.stream.read_exact(&mut buf) {
                Ok(()) => {}
                Err(_) => return None,
            }
            if buf[0] == b'$' {
                break;
            }
            if buf[0] == b'+' || buf[0] == b'-' {
                continue;
            }
            if buf[0] == 3 {
                return Some("\x03".to_string());
            }
        }

        let mut data = Vec::new();
        loop {
            match self.stream.read_exact(&mut buf) {
                Ok(()) => {}
                Err(_) => return None,
            }
            if buf[0] == b'#' {
                break;
            }
            data.push(buf[0]);
        }

        let mut cksum = [0u8; 2];
        if self.stream.read_exact(&mut cksum).is_err() {
            return None;
        }

        if !self.no_ack {
            let _ = self.stream.write_all(b"+");
        }

        Some(String::from_utf8_lossy(&data).to_string())
    }

    fn send_packet(&mut self, data: &str) {
        let cksum: u8 = data.bytes().fold(0u8, |acc, b| acc.wrapping_add(b));
        let pkt = format!("${data}#{cksum:02x}");
        let _ = self.stream.write_all(pkt.as_bytes());
        let _ = self.stream.flush();

        if !self.no_ack {
            let mut buf = [0u8; 1];
            let _ = self.stream.read_exact(&mut buf);
        }
    }

    fn handle_command<T: GdbTarget>(
        &mut self,
        cmd: &str,
        target: &mut T,
    ) -> Result<Option<String>, Box<dyn std::error::Error>> {
        if cmd == "\x03" {
            self.last_signal = 2; // SIGINT
            return Ok(Some(format!("T{:02x}", self.last_signal)));
        }

        let first = cmd.as_bytes().first().copied().unwrap_or(0);
        match first {
            b'?' => Ok(Some(self.stop_reply(target))),
            b'g' => Ok(Some(target.read_all_registers_hex())),
            b'G' => {
                target.write_all_registers_hex(&cmd[1..]);
                Ok(Some("OK".into()))
            }
            b'p' => {
                let regnum = usize::from_str_radix(&cmd[1..], 16).unwrap_or(0);
                Ok(Some(target.read_register_hex(regnum)))
            }
            b'P' => {
                if let Some(eq) = cmd.find('=') {
                    let regnum = usize::from_str_radix(&cmd[1..eq], 16).unwrap_or(0);
                    let hex = &cmd[eq + 1..];
                    target.write_register_hex(regnum, hex);
                    Ok(Some("OK".into()))
                } else {
                    Ok(Some("E01".into()))
                }
            }
            b'm' => {
                if let Some(comma) = cmd.find(',') {
                    let addr = u64::from_str_radix(&cmd[1..comma], 16).unwrap_or(0);
                    let len = usize::from_str_radix(&cmd[comma + 1..], 16).unwrap_or(0);
                    Ok(Some(match target.read_memory_hex(addr, len) {
                        Ok(h) => h,
                        Err(()) => "E14".into(),
                    }))
                } else {
                    Ok(Some("E01".into()))
                }
            }
            b'M' => {
                if let Some(colon) = cmd.find(':') {
                    let header = &cmd[1..colon];
                    let hex = &cmd[colon + 1..];
                    if let Some(comma) = header.find(',') {
                        let addr = u64::from_str_radix(&header[..comma], 16).unwrap_or(0);
                        let _len = usize::from_str_radix(&header[comma + 1..], 16).unwrap_or(0);
                        target.write_memory_hex(addr, hex);
                        Ok(Some("OK".into()))
                    } else {
                        Ok(Some("E01".into()))
                    }
                } else {
                    Ok(Some("E01".into()))
                }
            }
            b'c' => {
                if cmd.len() > 1 {
                    if let Ok(addr) = u64::from_str_radix(&cmd[1..], 16) {
                        target.set_pc(addr);
                    }
                }
                let reason = self.do_continue(target);
                Ok(Some(self.reason_to_stop_reply(target, &reason)))
            }
            b's' => {
                if cmd.len() > 1 {
                    if let Ok(addr) = u64::from_str_radix(&cmd[1..], 16) {
                        target.set_pc(addr);
                    }
                }
                let reason = self.do_step(target);
                Ok(Some(self.reason_to_stop_reply(target, &reason)))
            }
            b'Z' => self.handle_set_breakpoint(target, cmd),
            b'z' => self.handle_remove_breakpoint(target, cmd),
            b'D' => Ok(Some("OK".into())),
            b'k' => Ok(None),
            b'H' | b'T' => Ok(Some("OK".into())),
            b'q' | b'Q' => self.handle_query(target, cmd),
            b'v' => self.handle_v_command(target, cmd),
            _ => {
                log::debug!("GDB: unhandled command '{cmd}'");
                Ok(Some(String::new()))
            }
        }
    }

    fn handle_query<T: GdbTarget>(
        &mut self,
        target: &T,
        cmd: &str,
    ) -> Result<Option<String>, Box<dyn std::error::Error>> {
        if cmd.starts_with("qSupported") {
            let features = [
                "PacketSize=4000",
                "QStartNoAckMode+",
                "qXfer:features:read+",
                "swbreak+",
                "hwbreak+",
                "vContSupported+",
            ]
            .join(";");
            return Ok(Some(features));
        }

        if cmd == "QStartNoAckMode" {
            return Ok(Some("OK".into()));
        }

        if cmd == "qAttached" {
            return Ok(Some("1".into()));
        }

        if cmd == "qC" {
            return Ok(Some("QC1".into()));
        }

        if cmd == "qfThreadInfo" {
            return Ok(Some("m1".into()));
        }

        if cmd == "qsThreadInfo" {
            return Ok(Some("l".into()));
        }

        if cmd.starts_with("qXfer:features:read:target.xml:") {
            let xml = self.target_xml(target);
            let rest = &cmd["qXfer:features:read:target.xml:".len()..];
            if let Some(comma) = rest.find(',') {
                let offset = usize::from_str_radix(&rest[..comma], 16).unwrap_or(0);
                let length = usize::from_str_radix(&rest[comma + 1..], 16).unwrap_or(0);
                let data = if offset >= xml.len() {
                    String::new()
                } else {
                    let end = (offset + length).min(xml.len());
                    xml[offset..end].to_string()
                };
                let prefix = if offset + length >= xml.len() {
                    "l"
                } else {
                    "m"
                };
                return Ok(Some(format!("{prefix}{data}")));
            }
        }

        if cmd == "qOffsets" {
            return Ok(Some("Text=0;Data=0;Bss=0".into()));
        }

        if cmd == "qSymbol::" {
            return Ok(Some("OK".into()));
        }

        Ok(Some(String::new()))
    }

    fn target_xml<T: GdbTarget>(&self, target: &T) -> String {
        format!(
            r#"<?xml version="1.0"?>
<!DOCTYPE target SYSTEM "gdb-target.dtd">
<target version="1.0">
  <architecture>{}</architecture>
</target>"#,
            target.gdb_arch().gdb_name()
        )
    }

    fn handle_v_command<T: GdbTarget>(
        &mut self,
        target: &mut T,
        cmd: &str,
    ) -> Result<Option<String>, Box<dyn std::error::Error>> {
        if cmd == "vCont?" {
            return Ok(Some("vCont;c;s;t".into()));
        }

        if cmd.starts_with("vCont;") {
            let action = &cmd[6..];
            if action.starts_with('c') {
                let reason = self.do_continue(target);
                return Ok(Some(self.reason_to_stop_reply(target, &reason)));
            }
            if action.starts_with('s') {
                let reason = self.do_step(target);
                return Ok(Some(self.reason_to_stop_reply(target, &reason)));
            }
            if action.starts_with('t') {
                return Ok(Some(self.stop_reply(target)));
            }
        }

        if cmd == "vMustReplyEmpty" {
            return Ok(Some(String::new()));
        }

        Ok(Some(String::new()))
    }

    fn do_step<T: GdbTarget>(&mut self, target: &mut T) -> Result<ExitReason, T::Error> {
        if target.is_exited() {
            return Ok(ExitReason::Exit(target.exit_code().unwrap_or(0)));
        }
        target.step()
    }

    fn do_continue<T: GdbTarget>(&mut self, target: &mut T) -> Result<ExitReason, T::Error> {
        if target.is_exited() {
            return Ok(ExitReason::Exit(target.exit_code().unwrap_or(0)));
        }
        target.continue_execution()
    }

    fn stop_reply<T: GdbTarget>(&self, target: &T) -> String {
        if target.is_exited() {
            let code = target.exit_code().unwrap_or(0);
            return format!("W{:02x}", code as u8);
        }

        let arch = target.gdb_arch();
        let regs = target.expedited_regs();
        let size = arch.reg_size();
        let sp_hex = le_hex(regs.sp, size);
        let bp_hex = le_hex(regs.bp, size);
        let pc_hex = le_hex(regs.pc, size);

        format!(
            "T{:02x}{:02x}:{};{:02x}:{};{:02x}:{};thread:1;",
            self.last_signal, regs.sp_num, sp_hex, regs.bp_num, bp_hex, regs.pc_num, pc_hex,
        )
    }

    fn reason_to_stop_reply<T: GdbTarget>(
        &mut self,
        target: &T,
        reason: &Result<ExitReason, T::Error>,
    ) -> String {
        match reason {
            Ok(ExitReason::Exit(code)) => format!("W{:02x}", *code as u8),
            Ok(ExitReason::Breakpoint) => {
                self.last_signal = 5; // SIGTRAP
                self.stop_reply(target)
            }
            Ok(ExitReason::MaxInstructions) | Ok(ExitReason::Running) => {
                self.last_signal = 5;
                self.stop_reply(target)
            }
            Ok(ExitReason::NeedsStdin(_)) => {
                self.last_signal = 5;
                self.stop_reply(target)
            }
            Err(e) => {
                log::error!("GDB: target error: {e}");
                self.last_signal = 11; // SIGSEGV
                self.stop_reply(target)
            }
        }
    }

    fn handle_set_breakpoint<T: GdbTarget>(
        &mut self,
        target: &mut T,
        cmd: &str,
    ) -> Result<Option<String>, Box<dyn std::error::Error>> {
        let parts: Vec<&str> = cmd[1..].splitn(3, ',').collect();
        if parts.len() < 2 {
            return Ok(Some("E01".into()));
        }
        let bp_type = parts[0];
        let addr = u64::from_str_radix(parts[1], 16).unwrap_or(0);

        match bp_type {
            "0" | "1" => {
                target.add_breakpoint(addr);
                Ok(Some("OK".into()))
            }
            _ => Ok(Some(String::new())),
        }
    }

    fn handle_remove_breakpoint<T: GdbTarget>(
        &mut self,
        target: &mut T,
        cmd: &str,
    ) -> Result<Option<String>, Box<dyn std::error::Error>> {
        let parts: Vec<&str> = cmd[1..].splitn(3, ',').collect();
        if parts.len() < 2 {
            return Ok(Some("E01".into()));
        }
        let bp_type = parts[0];
        let addr = u64::from_str_radix(parts[1], 16).unwrap_or(0);

        match bp_type {
            "0" | "1" => {
                target.remove_breakpoint(addr);
                Ok(Some("OK".into()))
            }
            _ => Ok(Some(String::new())),
        }
    }
}

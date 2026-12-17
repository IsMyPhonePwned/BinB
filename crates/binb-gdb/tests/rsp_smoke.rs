//! Speak a minimal GDB RSP conversation against a hello-x64 Machine.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use binb_exec::{LoadOptions, Machine};
use binb_gdb::run_gdb_session;

fn checksum(data: &str) -> u8 {
    data.bytes().fold(0u8, |acc, b| acc.wrapping_add(b))
}

fn send(stream: &mut TcpStream, data: &str) {
    let pkt = format!("${data}#{:02x}", checksum(data));
    stream.write_all(pkt.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut ack = [0u8; 1];
    stream.read_exact(&mut ack).unwrap();
    assert_eq!(ack[0], b'+');
}

fn recv(stream: &mut TcpStream) -> String {
    let mut buf = [0u8; 1];
    loop {
        stream.read_exact(&mut buf).unwrap();
        if buf[0] == b'$' {
            break;
        }
    }
    let mut data = Vec::new();
    loop {
        stream.read_exact(&mut buf).unwrap();
        if buf[0] == b'#' {
            break;
        }
        data.push(buf[0]);
    }
    let mut cksum = [0u8; 2];
    stream.read_exact(&mut cksum).unwrap();
    stream.write_all(b"+").unwrap();
    String::from_utf8(data).unwrap()
}

#[test]
fn rsp_step_continue_exit() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let bytes = std::fs::read("../binb-exec/testdata/hello-x64").expect("hello-x64");
        let mut machine = Machine::from_elf(
            &bytes,
            LoadOptions::default().args([b"hello-x64".as_slice()]),
        )
        .unwrap();
        run_gdb_session(&mut machine, stream).unwrap();
        assert!(machine.is_exited());
        assert_eq!(machine.exit_code(), Some(0));
        assert!(
            String::from_utf8_lossy(&machine.stdout()).contains("Hello"),
            "stdout={:?}",
            String::from_utf8_lossy(&machine.stdout())
        );
    });

    thread::sleep(Duration::from_millis(50));
    let mut client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();

    send(&mut client, "qSupported:swbreak+;hwbreak+");
    let supported = recv(&mut client);
    assert!(supported.contains("PacketSize="), "{supported}");

    send(&mut client, "?");
    let stop = recv(&mut client);
    assert!(stop.starts_with('T'), "{stop}");

    send(&mut client, "g");
    let regs = recv(&mut client);
    assert!(regs.len() > 16, "regs too short: {regs}");

    send(&mut client, "s");
    let after_step = recv(&mut client);
    assert!(
        after_step.starts_with('T') || after_step.starts_with('W'),
        "{after_step}"
    );

    send(&mut client, "c");
    let done = recv(&mut client);
    assert!(done.starts_with('W'), "expected exit Wxx, got {done}");
    assert_eq!(&done[1..], "00");

    send(&mut client, "D");
    let detach = recv(&mut client);
    assert_eq!(detach, "OK");

    server.join().unwrap();
}

#[test]
fn rsp_software_breakpoint() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let entry = {
        let bytes = std::fs::read("../binb-exec/testdata/hello-x64").unwrap();
        let m = Machine::from_elf(
            &bytes,
            LoadOptions::default().args([b"hello-x64".as_slice()]),
        )
        .unwrap();
        m.guest().pc()
    };

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let bytes = std::fs::read("../binb-exec/testdata/hello-x64").unwrap();
        let mut machine = Machine::from_elf(
            &bytes,
            LoadOptions::default().args([b"hello-x64".as_slice()]),
        )
        .unwrap();
        run_gdb_session(&mut machine, stream).unwrap();
    });

    thread::sleep(Duration::from_millis(50));
    let mut client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();

    send(&mut client, &format!("Z0,{entry:x},1"));
    assert_eq!(recv(&mut client), "OK");

    send(&mut client, "c");
    let hit = recv(&mut client);
    assert!(hit.starts_with('T'), "expected trap, got {hit}");
    assert!(hit.contains("05"), "{hit}");

    // Clear BP and finish.
    send(&mut client, &format!("z0,{entry:x},1"));
    assert_eq!(recv(&mut client), "OK");

    send(&mut client, "c");
    let done = recv(&mut client);
    assert!(done.starts_with('W'), "{done}");

    send(&mut client, "D");
    let _ = recv(&mut client);
    server.join().unwrap();
}

use std::io;
use std::os::windows::io::AsRawSocket;

extern "system" {
    fn WSAIoctl(
        s: usize,
        dwIoControlCode: u32,
        lpvInBuffer: *mut core::ffi::c_void,
        cbInBuffer: u32,
        lpvOutBuffer: *mut core::ffi::c_void,
        cbOutBuffer: u32,
        lpcbBytesReturned: *mut u32,
        lpOverlapped: *mut core::ffi::c_void,
        lpCompletionRoutine: *mut core::ffi::c_void,
    ) -> i32;
}

/// Clear `SIO_UDP_CONNRESET` on a bound UDP socket.
///
/// Windows reports an inbound ICMP "port unreachable" as a sticky WSAECONNRESET
/// on *connected* datagram sockets. Hole punching shares one socket across many
/// connected probes, so the behavior must be turned off or a single closed port
/// breaks every later send on that socket.
pub(super) fn disable_icmp_conn_reset(socket: &socket2::Socket) -> io::Result<()> {
    const SIO_UDP_CONNRESET: u32 = 0x9800000C;
    let disabled: i32 = 0; // FALSE: do not raise WSAECONNRESET from ICMP errors
    let mut bytes_returned: u32 = 0;
    let rc = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            &disabled as *const i32 as *mut core::ffi::c_void,
            core::mem::size_of::<i32>() as u32,
            core::ptr::null_mut(),
            0,
            &mut bytes_returned,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

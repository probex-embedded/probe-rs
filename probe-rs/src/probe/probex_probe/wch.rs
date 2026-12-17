// SPDX-License-Identifier: BSD-3-Clause
//! Same-session SDI to short-frame RVSWD handoff for dual-mode WCH targets.
use super::{
    ProbeXProbeError, ProbeXProbeTransport, RISCV_DMI_READ, RISCV_DMI_WRITE, TUNNEL_CONTROL,
    TUNNEL_RISCV, protocol,
};

const WCH: u8 = 4;
const REFERENCE: u32 = 8_000_000;
type Reply = Result<Vec<u8>, ProbeXProbeError>;

fn configure(
    exchange: &mut impl FnMut(u8, &[u8]) -> Reply,
    transport: ProbeXProbeTransport,
    hz: u32,
) -> Result<u32, ProbeXProbeError> {
    let reply = exchange(TUNNEL_CONTROL, &transport.configure_request(hz))?;
    protocol::parse_configure_clock(&reply, transport.id())
}

fn word(reply: Vec<u8>) -> Result<u32, ProbeXProbeError> {
    if reply.len() != 6 {
        return Err(ProbeXProbeError::Protocol(
            "invalid WCH register reply".into(),
        ));
    }
    protocol::parse_dmi_read(&reply)
}

fn ack(reply: Vec<u8>) -> Result<(), ProbeXProbeError> {
    if reply.len() != 2 {
        return Err(ProbeXProbeError::Protocol(
            "invalid WCH write acknowledgement".into(),
        ));
    }
    Ok(())
}

const ID: [u8; 5] = [RISCV_DMI_READ, 0x7f, 0, 0, 0];

fn identify_sdi(exchange: &mut impl FnMut(u8, &[u8]) -> Reply) -> Result<u32, ProbeXProbeError> {
    if configure(exchange, ProbeXProbeTransport::WchSdi, REFERENCE)? != REFERENCE {
        return Err(ProbeXProbeError::Protocol(
            "SDI handoff requires 8 MHz".into(),
        ));
    }
    let cpbr = word(exchange(WCH, &[1, 0x7c])?)?;
    // Reject truncated packets with a pulled-up tail even if the version matches.
    if cpbr & 0xffff_84cd != 0x1153_8401 {
        return Err(ProbeXProbeError::Protocol(
            "invalid dual-wire SDI capability register".into(),
        ));
    }
    let id = word(exchange(TUNNEL_RISCV, &ID)?)?;
    if !matches!(id & 0xffff_fff0, 0x3150_0010 | 0x4670_0010) {
        return Err(ProbeXProbeError::Protocol(format!(
            "unsupported dual-mode WCH ID {id:#010x}"
        )));
    }
    Ok(id)
}

pub(super) fn connect(
    restore_id: &mut Option<u32>,
    hz: u32,
    mut exchange: impl FnMut(u8, &[u8]) -> Reply,
) -> Result<u32, ProbeXProbeError> {
    if restore_id.is_none() {
        let id = identify_sdi(&mut exchange)?;
        ack(exchange(WCH, &[2, 0x7e, 1, 4])?)?;
        // A lost commit reply does not imply the target stayed in SDI.
        *restore_id = Some(id);
        ack(exchange(WCH, &[2, 0x7d, 3, 0x84])?)?;
    }
    let actual = configure(&mut exchange, ProbeXProbeTransport::WchRvswd, hz)?;
    if Some(word(exchange(TUNNEL_RISCV, &ID)?)?) != *restore_id {
        return Err(ProbeXProbeError::Protocol(
            "WCH ID changed during RVSWD handoff".into(),
        ));
    }
    Ok(actual)
}

pub(super) fn restore(
    id: u32,
    configured: bool,
    mut exchange: impl FnMut(u8, &[u8]) -> Reply,
) -> Result<(), ProbeXProbeError> {
    if !configured {
        configure(&mut exchange, ProbeXProbeTransport::WchRvswd, REFERENCE)?;
    }
    if word(exchange(TUNNEL_RISCV, &ID)?)? != id {
        return Err(ProbeXProbeError::Protocol(
            "WCH ID changed before SDI restore".into(),
        ));
    }
    ack(exchange(
        TUNNEL_RISCV,
        &[RISCV_DMI_WRITE, 0x7e, 0, 0, 0, 1, 0x84, 0xa5, 0x5a],
    )?)?;
    // The target may change protocols before acknowledging the commit.
    match exchange(
        TUNNEL_RISCV,
        &[RISCV_DMI_WRITE, 0x7d, 0, 0, 0, 3, 0x84, 0xa5, 0x5a],
    ) {
        Ok(reply) => ack(reply)?,
        Err(ProbeXProbeError::Firmware {
            status: 4 | 5 | 8, ..
        }) => (),
        Err(error) => return Err(error),
    }
    if identify_sdi(&mut exchange)? != id {
        return Err(ProbeXProbeError::Protocol(
            "could not verify restored SDI target".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const CHIP: u32 = 0x3150_0011;
    fn data(op: u8, value: u32) -> Vec<u8> {
        let mut reply = vec![op, 0];
        reply.extend(value.to_le_bytes());
        reply
    }
    fn respond(t: u8, p: &[u8]) -> Reply {
        Ok(match (t, p) {
            (0, [0x21, kind, 0, 0, 0, hz @ ..]) => {
                let mut reply = vec![0x21, 0, *kind, 0, 0, 0, 0, 0, 0, 0];
                reply.extend(hz);
                reply
            }
            (4, [1, 0x7c]) => data(1, 0x1153_8401),
            (1, [3, 0x7f, 0, 0, 0]) => data(3, CHIP),
            (4, [2, 0x7e, 1, 4] | [2, 0x7d, 3, 0x84]) => vec![2, 0],
            (
                1,
                [4, 0x7e, 0, 0, 0, 1, 0x84, 0xa5, 0x5a] | [4, 0x7d, 0, 0, 0, 3, 0x84, 0xa5, 0x5a],
            ) => vec![4, 0],
            _ => panic!("unexpected exchange {t}: {p:?}"),
        })
    }
    #[test]
    fn handoff_once_then_change_speed_and_restore() {
        let mut calls = vec![];
        let mut io = |t, p: &[u8]| {
            calls.push((t, p[1]));
            respond(t, p)
        };
        let mut id = None;
        assert_eq!(connect(&mut id, 4_000_000, &mut io).unwrap(), 4_000_000);
        assert_eq!(id, Some(CHIP));
        assert_eq!(connect(&mut id, 2_000_000, &mut io).unwrap(), 2_000_000);
        restore(CHIP, true, &mut io).unwrap();
        assert_eq!(
            calls,
            [
                (0, 5),
                (4, 0x7c),
                (1, 0x7f),
                (4, 0x7e),
                (4, 0x7d),
                (0, 6),
                (1, 0x7f),
                (0, 6),
                (1, 0x7f),
                (1, 0x7f),
                (1, 0x7e),
                (1, 0x7d),
                (0, 5),
                (4, 0x7c),
                (1, 0x7f)
            ]
        );
    }

    #[test]
    fn bad_sdi_evidence_never_writes() {
        for (reg, bad) in [
            (0x7c, data(1, 0x1153_ffff)),
            (0x7c, vec![1, 0]),
            (0x7f, data(3, 0)),
            (
                5,
                respond(
                    0,
                    &ProbeXProbeTransport::WchSdi.configure_request(1_000_000),
                )
                .unwrap(),
            ),
        ] {
            let mut id = None;
            assert!(
                connect(&mut id, REFERENCE, |t, p| {
                    assert!(!matches!(p[0], 2 | 4));
                    if p[1] == reg {
                        Ok(bad.clone())
                    } else {
                        respond(t, p)
                    }
                })
                .is_err()
            );
            assert_eq!(id, None);
        }
    }

    #[test]
    fn interrupted_commit_keeps_cleanup_pending_but_never_writes_to_another_chip() {
        let mut id = None;
        assert!(
            connect(&mut id, REFERENCE, |t, p| if p[1] == 0x7d {
                Ok(vec![])
            } else {
                respond(t, p)
            })
            .is_err()
        );
        assert_eq!(id, Some(CHIP));
        assert!(
            restore(CHIP, false, |t, p| {
                assert_ne!(p[0], 4);
                if p[1] == 0x7f {
                    Ok(data(3, 0x4670_0011))
                } else {
                    respond(t, p)
                }
            })
            .is_err()
        );
    }

    #[test]
    fn restore_checks_sdi_even_if_commit_times_out() {
        for observed in [CHIP, 0x4670_0011] {
            let mut switched = false;
            let result = restore(CHIP, true, |t, p| {
                if p[1] == 0x7d {
                    switched = true;
                    return Err(ProbeXProbeError::Firmware {
                        tunnel: t,
                        opcode: p[0],
                        status: 5,
                        status_name: "timeout",
                    });
                }
                if switched && p == ID {
                    return Ok(data(3, observed));
                }
                respond(t, p)
            });
            assert!(switched);
            assert_eq!(result.is_ok(), observed == CHIP);
        }
    }

    #[test]
    fn direct_only_and_distinct_from_plain_rvswd() {
        let transport: ProbeXProbeTransport =
            serde_json::from_str(r#""wchrvswd-from-sdi""#).unwrap();
        assert_eq!(transport, ProbeXProbeTransport::WchRvswdFromSdi);
        assert!(transport.is_wch());
        assert!(
            transport
                .validate_mode(super::super::ProbeXProbeMode::RawJtag)
                .is_err()
        );
        assert_eq!(transport.id(), ProbeXProbeTransport::WchRvswd.id());
    }
}

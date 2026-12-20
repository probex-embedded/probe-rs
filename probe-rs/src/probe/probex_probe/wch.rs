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

fn check_cpbr(cpbr: u32) -> Result<(), ProbeXProbeError> {
    // Reject truncated packets with a pulled-up tail even if the version matches.
    if cpbr & 0xffff_84cd != 0x1153_8401 {
        return Err(ProbeXProbeError::Protocol(
            "invalid dual-mode WCH capability register".into(),
        ));
    }
    Ok(())
}

fn read_id(exchange: &mut impl FnMut(u8, &[u8]) -> Reply) -> Result<u32, ProbeXProbeError> {
    let id = word(exchange(TUNNEL_RISCV, &ID)?)?;
    if !matches!(id & 0xffff_fff0, 0x3150_0010 | 0x4670_0010) {
        return Err(ProbeXProbeError::Protocol(format!(
            "unsupported dual-mode WCH ID {id:#010x}"
        )));
    }
    Ok(id)
}

fn identify_sdi(exchange: &mut impl FnMut(u8, &[u8]) -> Reply) -> Result<u32, ProbeXProbeError> {
    if configure(exchange, ProbeXProbeTransport::WchSdi, REFERENCE)? != REFERENCE {
        return Err(ProbeXProbeError::Protocol(
            "SDI handoff requires 8 MHz".into(),
        ));
    }
    check_cpbr(word(exchange(WCH, &[1, 0x7c])?)?)?;
    read_id(exchange)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum State {
    Unknown,
    // Already in RVSWD on entry. This session owes no SDI restore.
    AlreadyRvswd(u32),
    // Either commit may have taken effect before its reply was lost.
    Uncertain(u32),
    Switched(u32),
}

// Only a wire fault permits probing the other mode. Invalid evidence, a
// changed ID or a lost USB session must stop the operation.
fn detect_sdi(
    expected: Option<u32>,
    exchange: &mut impl FnMut(u8, &[u8]) -> Reply,
) -> Result<Option<u32>, ProbeXProbeError> {
    match identify_sdi(exchange) {
        Ok(id) if expected.is_none_or(|old| old == id) => Ok(Some(id)),
        Ok(_) => Err(ProbeXProbeError::Protocol(
            "WCH ID changed during SDI recovery".into(),
        )),
        // Once CPBR has validated SDI, a failed ID read is not evidence of RVSWD.
        Err(ProbeXProbeError::Firmware {
            tunnel: TUNNEL_CONTROL | WCH,
            status: 5 | 8,
            ..
        }) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn connect(
    state: &mut State,
    hz: u32,
    mut exchange: impl FnMut(u8, &[u8]) -> Reply,
) -> Result<u32, ProbeXProbeError> {
    let expected = match *state {
        State::Unknown => None,
        State::Uncertain(id) => Some(id),
        State::AlreadyRvswd(id) | State::Switched(id) => {
            return connect_rvswd(id, hz, &mut exchange);
        }
    };
    let id = match (detect_sdi(expected, &mut exchange)?, expected) {
        (Some(id), _) => {
            ack(exchange(WCH, &[2, 0x7e, 1, 4])?)?;
            *state = State::Uncertain(id);
            ack(exchange(WCH, &[2, 0x7d, 3, 0x84])?)?;
            id
        }
        (None, Some(id)) => id,
        (None, None) => {
            let actual = configure(&mut exchange, ProbeXProbeTransport::WchRvswd, hz)?;
            let cpbr = word(exchange(TUNNEL_RISCV, &[RISCV_DMI_READ, 0x7c, 0, 0, 0])?)?;
            check_cpbr(cpbr)?;
            *state = State::AlreadyRvswd(read_id(&mut exchange)?);
            return Ok(actual);
        }
    };
    let actual = connect_rvswd(id, hz, &mut exchange)?;
    *state = State::Switched(id);
    Ok(actual)
}

fn connect_rvswd(
    id: u32,
    hz: u32,
    exchange: &mut impl FnMut(u8, &[u8]) -> Reply,
) -> Result<u32, ProbeXProbeError> {
    let actual = configure(exchange, ProbeXProbeTransport::WchRvswd, hz)?;
    if word(exchange(TUNNEL_RISCV, &ID)?)? != id {
        return Err(ProbeXProbeError::Protocol(
            "WCH ID changed during RVSWD handoff".into(),
        ));
    }
    Ok(actual)
}

pub(super) fn restore(
    state: &mut State,
    configured: bool,
    mut exchange: impl FnMut(u8, &[u8]) -> Reply,
) -> Result<(), ProbeXProbeError> {
    let id = match *state {
        State::Unknown | State::AlreadyRvswd(_) => {
            *state = State::Unknown;
            return Ok(());
        }
        State::Uncertain(id) if detect_sdi(Some(id), &mut exchange)?.is_some() => {
            *state = State::Unknown;
            return Ok(());
        }
        State::Uncertain(id) | State::Switched(id) => id,
    };
    if !configured || matches!(state, State::Uncertain(_)) {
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
    *state = State::Uncertain(id);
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
    *state = State::Unknown;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{CONTROL_RELEASE_DEBUG_TRANSPORT, release_transport};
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
            (0, [CONTROL_RELEASE_DEBUG_TRANSPORT]) => vec![CONTROL_RELEASE_DEBUG_TRANSPORT, 0],
            (4, [1, 0x7c]) => data(1, 0x1153_8401),
            (1, [3, 0x7c, 0, 0, 0]) => data(3, 0x1153_8403),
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
        let mut state = State::Unknown;
        assert_eq!(connect(&mut state, 4_000_000, &mut io).unwrap(), 4_000_000);
        assert_eq!(state, State::Switched(CHIP));
        assert_eq!(connect(&mut state, 2_000_000, &mut io).unwrap(), 2_000_000);
        restore(&mut state, true, &mut io).unwrap();
        assert_eq!(state, State::Unknown);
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
            let mut state = State::Unknown;
            assert!(
                connect(&mut state, REFERENCE, |t, p| {
                    assert!(!matches!(p[0], 2 | 4));
                    if p[1] == reg {
                        Ok(bad.clone())
                    } else {
                        respond(t, p)
                    }
                })
                .is_err()
            );
            assert_eq!(state, State::Unknown);
        }
    }

    #[test]
    fn interrupted_commit_keeps_cleanup_pending_but_never_writes_to_another_chip() {
        let mut state = State::Unknown;
        assert!(
            connect(&mut state, REFERENCE, |t, p| if p[1] == 0x7d {
                Ok(vec![])
            } else {
                respond(t, p)
            })
            .is_err()
        );
        assert_eq!(state, State::Uncertain(CHIP));
        assert!(
            restore(&mut state, false, |t, p| {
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
            let mut state = State::Switched(CHIP);
            let result = restore(&mut state, true, |t, p| {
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

    fn timeout(tunnel: u8, opcode: u8) -> ProbeXProbeError {
        ProbeXProbeError::Firmware {
            tunnel,
            opcode,
            status: 5,
            status_name: "timeout",
        }
    }

    #[test]
    fn initial_rvswd_is_preserved_and_next_session_redetects() {
        let mut state = State::Unknown;
        let mut needed = true;
        let mut calls = vec![];
        let mut io = |t, p: &[u8]| {
            calls.push((t, p.get(1).copied()));
            assert!(!matches!(p[0], 2 | 4));
            if t == TUNNEL_CONTROL && p.get(1) == Some(&5) {
                return Err(timeout(t, p[0]));
            }
            respond(t, p)
        };
        connect(&mut state, REFERENCE, &mut io).unwrap();
        assert_eq!(state, State::AlreadyRvswd(CHIP));
        connect(&mut state, 2_000_000, &mut io).unwrap();
        release_transport(&mut state, &mut needed, true, &mut io).unwrap();
        assert_eq!(state, State::Unknown);
        assert_eq!(
            calls,
            [
                (0, Some(5)),
                (0, Some(6)),
                (1, Some(0x7c)),
                (1, Some(0x7f)),
                (0, Some(6)),
                (1, Some(0x7f)),
                (0, None)
            ]
        );
        connect(&mut state, REFERENCE, respond).unwrap();
        assert_eq!(state, State::Switched(CHIP));
    }

    #[test]
    fn sdi_id_timeout_does_not_authorize_fallback() {
        let mut state = State::Unknown;
        let result = connect(&mut state, REFERENCE, |t, p| {
            assert!(!matches!(p[0], 2 | 4));
            assert_ne!((t, p[1]), (TUNNEL_CONTROL, 6));
            if p == ID {
                return Err(timeout(t, p[0]));
            }
            respond(t, p)
        });
        assert!(result.is_err());
        assert_eq!(state, State::Unknown);
    }

    #[test]
    fn unknown_target_requires_valid_rvswd_evidence() {
        for bad_register in [0x7c, 0x7f] {
            let mut state = State::Unknown;
            let result = connect(&mut state, REFERENCE, |t, p| {
                assert!(!matches!(p[0], 2 | 4));
                match (t, p[1]) {
                    (0, 5) => Err(ProbeXProbeError::Firmware {
                        tunnel: t,
                        opcode: p[0],
                        status: 8,
                        status_name: "I/O fault",
                    }),
                    (1, reg) if reg == bad_register => Ok(data(3, 0xffff_ffff)),
                    _ => respond(t, p),
                }
            });
            assert!(result.is_err());
            assert_eq!(state, State::Unknown);
        }
    }

    #[test]
    fn retry_after_lost_commit_checks_both_possible_modes() {
        for stayed_sdi in [false, true] {
            let mut state = State::Unknown;
            let first = connect(&mut state, REFERENCE, |t, p| {
                if t == WCH && p[1] == 0x7d {
                    return Err(timeout(t, p[0]));
                }
                respond(t, p)
            });
            assert!(first.is_err());
            assert_eq!(state, State::Uncertain(CHIP));

            let mut calls = vec![];
            connect(&mut state, REFERENCE, |t, p| {
                calls.push((t, p[1]));
                if !stayed_sdi && t == WCH && p[1] == 0x7c {
                    return Err(timeout(t, p[0]));
                }
                respond(t, p)
            })
            .unwrap();
            let mut expected = vec![(0, 5), (4, 0x7c)];
            if stayed_sdi {
                expected.extend([(1, 0x7f), (4, 0x7e), (4, 0x7d)]);
            }
            expected.extend([(0, 6), (1, 0x7f)]);
            assert_eq!(calls, expected);
            assert_eq!(state, State::Switched(CHIP));
        }
    }

    #[test]
    fn uncertain_mode_never_writes_on_id_mismatch() {
        for sdi in [false, true] {
            let mut state = State::Uncertain(CHIP);
            let io = |t, p: &[u8]| {
                assert!(!matches!(p[0], 2 | 4));
                if !sdi && t == WCH {
                    return Err(timeout(t, p[0]));
                }
                if p == ID {
                    return Ok(data(3, 0x4670_0011));
                }
                respond(t, p)
            };
            assert!(connect(&mut state, REFERENCE, io).is_err());
            assert!(restore(&mut state, false, io).is_err());
            assert_eq!(state, State::Uncertain(CHIP));
        }
    }

    #[test]
    fn failed_restore_reacquires_released_transport_and_checks_id() {
        let mut state = State::Switched(CHIP);
        let mut needed = true;
        let mut calls = vec![];
        let mut io = |t, p: &[u8]| {
            calls.push((t, p.to_vec()));
            if calls.len() == 1 {
                return Err(timeout(t, p[0]));
            }
            respond(t, p)
        };
        assert!(release_transport(&mut state, &mut needed, true, &mut io).is_err());
        assert_eq!(state, State::Switched(CHIP));
        assert!(!needed);
        release_transport(&mut state, &mut needed, false, &mut io).unwrap();
        assert_eq!(state, State::Unknown);
        assert!(!needed);
        assert_eq!(calls[0].1, ID);
        assert_eq!(calls[1].1, [CONTROL_RELEASE_DEBUG_TRANSPORT]);
        assert_eq!(
            calls[2].1,
            ProbeXProbeTransport::WchRvswd.configure_request(REFERENCE)
        );
        assert_eq!(calls[3].1, ID);
        assert_eq!(calls[4].1[0], RISCV_DMI_WRITE);
        assert_eq!(calls.last().unwrap().1, [CONTROL_RELEASE_DEBUG_TRANSPORT]);
        release_transport(&mut state, &mut needed, false, |_, _| {
            panic!("already released")
        })
        .unwrap();
    }

    #[test]
    fn retry_after_lost_restore_ack_verifies_sdi_without_rewriting() {
        let mut state = State::Switched(CHIP);
        let mut needed = true;
        let first = release_transport(&mut state, &mut needed, true, |t, p| {
            if t == TUNNEL_RISCV && p[1] == 0x7d {
                return Ok(vec![]);
            }
            respond(t, p)
        });
        assert!(first.is_err());
        assert_eq!(state, State::Uncertain(CHIP));
        assert!(!needed);
        let mut calls = vec![];
        release_transport(&mut state, &mut needed, false, |t, p| {
            calls.push(p.to_vec());
            respond(t, p)
        })
        .unwrap();
        assert_eq!(
            calls,
            [
                ProbeXProbeTransport::WchSdi
                    .configure_request(REFERENCE)
                    .to_vec(),
                vec![1, 0x7c],
                ID.to_vec(),
                vec![CONTROL_RELEASE_DEBUG_TRANSPORT]
            ]
        );
        assert_eq!(state, State::Unknown);
    }

    #[test]
    fn release_failure_after_verified_restore_only_retries_release() {
        let mut state = State::Switched(CHIP);
        let mut needed = true;
        let first = release_transport(&mut state, &mut needed, true, |t, p| {
            if p == [CONTROL_RELEASE_DEBUG_TRANSPORT] {
                return Err(timeout(t, p[0]));
            }
            respond(t, p)
        });
        assert!(first.is_err());
        assert_eq!(state, State::Unknown);
        assert!(needed);
        release_transport(&mut state, &mut needed, false, |t, p| {
            assert_eq!(p, [CONTROL_RELEASE_DEBUG_TRANSPORT]);
            respond(t, p)
        })
        .unwrap();
        assert!(!needed);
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

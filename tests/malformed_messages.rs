//! A malicious party must not be able to make an honest party panic by sending malformed or
//! tampered protocol messages. The honest party has to abort with an error instead.
//!
//! Each test wraps the contributor's channel and rewrites one of its outgoing messages (selected
//! by protocol phase) before the evaluator receives it.

use std::time::Duration;

use garble_lang::{compile, register_circuit::Circuit};
use polytune::{
    channel::{Channel, SimpleChannel},
    mpc,
};

type Rewrite = fn(Vec<u8>) -> Vec<u8>;

/// Forwards everything to the inner channel, but rewrites the first message sent in `phase`.
struct Tamper {
    inner: SimpleChannel,
    phase: &'static str,
    rewrite: Rewrite,
    done: std::sync::atomic::AtomicBool,
}

impl Channel for Tamper {
    type SendError = <SimpleChannel as Channel>::SendError;
    type RecvError = <SimpleChannel as Channel>::RecvError;

    async fn send_bytes_to(
        &self,
        party: usize,
        data: Vec<u8>,
        phase: &str,
    ) -> Result<(), Self::SendError> {
        use std::sync::atomic::Ordering::SeqCst;
        let data = if phase == self.phase && !self.done.swap(true, SeqCst) {
            (self.rewrite)(data)
        } else {
            data
        };
        self.inner.send_bytes_to(party, data, phase).await
    }

    async fn recv_bytes_from(&self, party: usize, phase: &str) -> Result<Vec<u8>, Self::RecvError> {
        self.inner.recv_bytes_from(party, phase).await
    }
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> T {
    bincode::serde::decode_from_slice(bytes, bincode::config::legacy())
        .expect("test decodes a well-formed message")
        .0
}

fn encode<T: serde::Serialize>(value: &T) -> Vec<u8> {
    bincode::serde::encode_to_vec(value, bincode::config::legacy()).unwrap()
}

/// Runs a 2PC of `x * y` (so there are AND gates) with party 1's outgoing message in `phase`
/// rewritten. Panics if either party panics or hangs; returns whether the evaluator aborted.
async fn run_tampered(phase: &'static str, rewrite: Rewrite) -> bool {
    let prg = compile("pub fn main(x: u8, y: u8) -> u8 { x * y }").unwrap();
    let circuit: Circuit = prg.circuit.clone().unwrap_ssa().into();
    let x = prg.parse_arg(0, "3u8").unwrap().as_bits();
    let y = prg.parse_arg(1, "5u8").unwrap().as_bits();

    let mut channels = SimpleChannel::channels(2).into_iter();
    let (ch0, ch1) = (channels.next().unwrap(), channels.next().unwrap());
    let ch1 = Tamper {
        inner: ch1,
        phase,
        rewrite,
        done: false.into(),
    };

    let c1 = circuit.clone();
    let contributor = tokio::spawn(async move { mpc(&ch1, &c1, &y, 0, 1, &[0, 1], None).await });
    let evaluator = tokio::spawn(async move { mpc(&ch0, &circuit, &x, 0, 0, &[0, 1], None).await });

    let timeout = Duration::from_secs(60);
    let eval = tokio::time::timeout(timeout, evaluator)
        .await
        .expect("evaluator hung")
        .expect("evaluator panicked on a malformed message");
    // The contributor may abort too (e.g. because the evaluator closed the channel), but it must
    // not panic either.
    let _ = tokio::time::timeout(timeout, contributor)
        .await
        .expect("contributor hung")
        .expect("contributor panicked");
    eval.is_err()
}

/// "fashare ver" carries one decommitment per check bit: a bit byte followed by MACs.
#[tokio::test(flavor = "multi_thread")]
async fn empty_fashare_decommitment_is_rejected() {
    let aborted = run_tampered("fashare ver", |bytes| {
        let mut dm: Vec<Vec<u8>> = decode(&bytes);
        dm[0].clear();
        encode(&dm)
    })
    .await;
    assert!(aborted);
}

#[tokio::test(flavor = "multi_thread")]
async fn short_fashare_decommitment_is_rejected() {
    let aborted = run_tampered("fashare ver", |bytes| {
        let mut dm: Vec<Vec<u8>> = decode(&bytes);
        dm[0].truncate(8);
        encode(&dm)
    })
    .await;
    assert!(aborted);
}

/// One `(d_values, d_macs)` pair per bucket; a `Mac` serializes as 16 bytes.
type DValues = Vec<(Vec<bool>, Vec<[u8; 16]>)>;

#[tokio::test(flavor = "multi_thread")]
async fn short_dvalues_are_rejected() {
    let aborted = run_tampered("dvalue", |bytes| {
        let mut d: DValues = decode(&bytes);
        d[0].0.pop();
        encode(&d)
    })
    .await;
    assert!(aborted);
}

/// A short MAC list used to make `zip` skip the MAC check (and the XOR) of the last d-values,
/// i.e. the peer's contribution to those d-values was treated as an unauthenticated `false`.
/// The run still aborted later, but the message must be rejected where it is checked.
#[tokio::test(flavor = "multi_thread")]
async fn short_dvalue_macs_are_rejected() {
    let aborted = run_tampered("dvalue", |bytes| {
        let mut d: DValues = decode(&bytes);
        d[0].1.pop();
        encode(&d)
    })
    .await;
    assert!(aborted);
}

/// Used to be accepted silently (the missing bytes acted as zeros).
#[tokio::test(flavor = "multi_thread")]
async fn short_alsz_setup_row_is_rejected() {
    let aborted = run_tampered("ALSZ_OT_setup", |bytes| {
        let mut rows: Vec<Vec<u8>> = decode(&bytes);
        rows[0].pop();
        encode(&rows)
    })
    .await;
    assert!(aborted);
}

/// Flipping the AEAD tag of every row of the first garbled gate makes decryption fail.
#[tokio::test(flavor = "multi_thread")]
async fn tampered_garbled_gate_is_rejected() {
    let aborted = run_tampered("preprocessed gates", |bytes| {
        let mut gates: Vec<[Vec<u8>; 4]> = decode(&bytes);
        for row in &mut gates[0] {
            *row.last_mut().unwrap() ^= 1;
        }
        encode(&gates)
    })
    .await;
    assert!(aborted);
}

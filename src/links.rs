//! File-based introductions. Only the vault sees the invitation pair.
//! Normal chat authorization is unchanged. A reply never creates a contact
//! without a separate Screen decision from the person who issued the invitation.
use super::*;
use crate::bus::TransportEvent;
use crate::transport::OpaquePacket;
use data_encoding::BASE64URL_NOPAD;

const MAGIC: &[u8] = b"OORTLINK1";
const CONTEXT: &str = "oort.invitation.reply.v1";
const AAD: &[u8] = b"oort.invitation.queue.v1";
const TTL: u64 = 86400;
const MAX: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Accept(String, String),
    Decide(String, bool),
    Status,
    Session(bool),
    Next,
    Receive(String, Vec<u8>),
    Delivered([u8;32]),
}

impl Action {
    pub(super) fn encode(&self, w: &mut BinWriter) -> io::Result<()> {
        match self {
            Self::Accept(uri, name) => { w.u8(1); w.str(uri,4096)?; w.str(name,256)?; }
            Self::Decide(uri, yes) => { w.u8(2); w.str(uri,4096)?; w.bool(*yes); }
            Self::Session(active) => { w.u8(7); w.bool(*active); }
            Self::Status => w.u8(3),
            Self::Next => w.u8(4),
            Self::Receive(origin, packet) => { w.u8(5); w.str(origin,1024)?; w.bytes(packet,8192)?; }
            Self::Delivered(id) => { w.u8(6); w.fixed(id); }
        }
        Ok(())
    }

    pub(super) fn decode(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(match r.u8()? {
            1 => Self::Accept(r.str(4096)?,r.str(256)?),
            2 => Self::Decide(r.str(4096)?,r.bool()?),
            7 => Self::Session(r.bool()?),
            3 => Self::Status,
            4 => Self::Next,
            5 => Self::Receive(r.str(1024)?,r.bytes(8192)?),
            6 => Self::Delivered(r.fixed()?),
            _ => return Err(invalid_data("unknown invitation action")),
        })
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Queue {
    inbox: Vec<Offer>,
    replies: Vec<Reply>,
    #[serde(default)]
    inbox_full: bool,
}
#[derive(Serialize, Deserialize)]
struct Offer { uri: String, expires: u64, declined: bool }
#[derive(Serialize, Deserialize)]
struct Reply {
    recipient: [u8;32],
    destination: String,
    packet: String,
    id: [u8;32],
    next: u64,
    expires: u64,
}

fn error(e: impl std::fmt::Display) -> String { e.to_string() }

pub(crate) fn parse(uri: &str) -> Result<FriendInvite,String> {
    let inv = FriendInvite::from_uri(uri).map_err(error)?;
    if !inv.destination.is_ascii() || inv.destination.len() > 1024 ||
        inv.nickname_hint.as_ref().is_some_and(|n| n.len() > 256 || n.chars().any(char::is_control)) {
        return Err("Invalid invitation details.".into());
    }
    Ok(inv)
}

impl VaultService {
    fn read_links(&self, now: u64) -> Result<Queue,String> {
        if !self.enclave.is_unlocked() { return Err("Unlock Oort first.".into()); }
        let store = self.store.as_ref().ok_or("Storage unavailable")?;
        let Some(bytes) = store.invitation_state().map_err(error)? else { return Ok(Queue::default()); };
        let (nonce, body) = bytes.split_at_checked(12).ok_or("Invalid queue")?;
        let sealed = SealedBox { nonce: nonce.try_into().map_err(error)?, ciphertext: body.into() };
        let mut raw = self.enclave.decrypt_local(&sealed,AAD).map_err(error)?;
        let decoded = std::str::from_utf8(&raw).map_err(error)
            .and_then(|s| toml::from_str::<Queue>(s).map_err(error));
        securezero(&mut raw);
        let mut queue = decoded?;
        queue.inbox.retain(|o| o.expires > now);
        queue.replies.retain(|o| o.expires > now);
        if queue.inbox.iter().all(|o| o.declined) {
            queue.inbox_full = false;
        }
        Ok(queue)
    }

    fn write_links(&self, queue: &Queue) -> Result<(),String> {
        let mut raw = toml::to_string(queue).map_err(error)?.into_bytes();
        let result = self.enclave.encrypt_local(&raw,AAD);
        securezero(&mut raw);
        let sealed = result.map_err(error)?;
        let mut data = sealed.nonce.to_vec();
        data.extend_from_slice(&sealed.ciphertext);
        self.store.as_ref().ok_or("Storage unavailable")?.save_invitation_state(&data).map_err(error)
    }

    fn local_address(&self) -> Result<String,String> {
        self.store.as_ref().ok_or("Storage unavailable")?.get_transport_destination()
            .map_err(error)?.map(|d| d.local_destination)
            .ok_or_else(|| "Waiting for your I2P address. Start i2pd, then try again.".into())
    }

    fn known_friend(&self, inv: &FriendInvite) -> Result<bool,String> {
        let id = crate::sign::encode_hex(&inv.signing_public[..16]);
        for c in self.load_decrypted_contacts()? {
            if c.id == id || c.signing_public == inv.signing_public || c.destination == inv.destination {
                if c.signing_public != inv.signing_public || c.x25519_public != inv.x25519_public ||
                    c.destination != inv.destination || c.route_override != inv.route_override {
                    return Err("This invitation conflicts with a saved friend. Check their identity first.".into());
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn save_friend(&mut self, inv: FriendInvite) -> Result<(),String> {
        if self.known_friend(&inv)? { return Ok(()); }
        let contact = DecryptedContact {
            id: crate::sign::encode_hex(&inv.signing_public[..16]),
            nickname: inv.nickname_hint.unwrap_or_else(|| inv.destination.chars().take(12).collect()),
            destination: inv.destination, signing_public: inv.signing_public,
            x25519_public: inv.x25519_public, route_override: inv.route_override,
            verified: false, created_at: unix_now_secs() as i64,
        };
        match self.handle_request(VaultCaller::Screen, VaultRequest::SaveContact(contact)).0 {
            VaultResponse::Ok => Ok(()),
            VaultResponse::Error(e) => Err(e),
            _ => Err("Unable to save this contact.".into()),
        }
    }

    // Both invites are inside the existing authenticated peer envelope. Return
    // the original invitation as proof that the sender actually received it.
    fn reply(&mut self, inv: &FriendInvite, name: String, now: u64) -> Result<Reply,String> {
        let address = self.local_address()?;
        if address == inv.destination || inv.signing_public == self.enclave.signing_public_key().map_err(error)? {
            return Err("This is your own invitation.".into());
        }
        if !inv.destination.ends_with(".b32.i2p") || inv.route_override.is_some() {
            return Err("Automatic replies need a direct I2P invitation. Use Add friend instead.".into());
        }
        let signed = self.handle_request(VaultCaller::Screen, VaultRequest::SignInvite {
            destination: address, nickname_hint: (!name.trim().is_empty()).then(|| name.trim().to_owned()),
            route_override: None,
        }).0;
        let VaultResponse::SignedInviteUri(mine) = signed else { return Err("Could not sign your reply.".into()); };
        let body = format!("{}\n{}", inv.compact_uri().map_err(error)?, mine);
        let sealed = self.enclave.seal_for_peers(CONTEXT, now as i64, &[inv.x25519_public], body.as_bytes()).map_err(error)?;
        let mut packet = MAGIC.to_vec();
        packet.extend_from_slice(&now.to_be_bytes());
        packet.extend_from_slice(&sealed.nonce);
        packet.extend_from_slice(&sealed.ciphertext);
        if packet.len() > 8192 { return Err("Invitation too large.".into()); }
        Ok(Reply { recipient: inv.signing_public, destination: inv.destination.clone(),
            id: *blake3::hash(&packet).as_bytes(), packet: BASE64URL_NOPAD.encode(&packet),
            next: now, expires: now+TTL })
    }

    fn verify_reply(&self, origin: &str, packet: &[u8], now: u64) -> Result<(FriendInvite,u64),String> {
        let raw = packet.strip_prefix(MAGIC).filter(|b| b.len() >= 89).ok_or("Incomplete reply")?;
        let sent = u64::from_be_bytes(raw[..8].try_into().map_err(error)?);
        if sent > now + 600 || sent.saturating_add(TTL) <= now { return Err("Expired reply".into()); }
        let sealed = SealedPeerMessage { nonce: raw[8..20].try_into().map_err(error)?, ciphertext: raw[20..].to_vec() };
        // This provisional identity is scoped to this reply only. It is never
        // registered as an allowed chat sender until the inviter approves.
        let candidate = PeerIdentity {
            signing_public: sealed.ciphertext[5..37].try_into().map_err(error)?,
            x25519_public: sealed.ciphertext[37..69].try_into().map_err(error)?,
        };
        let opened = self.enclave.open_from_peer(CONTEXT, sent as i64, &sealed, &[candidate]).map_err(error)?;
        let (original, response) = std::str::from_utf8(&opened.plaintext).map_err(error)?
            .split_once('\n').ok_or("Missing invitation proof")?;
        let mine = parse(original)?;
        let friend = parse(response)?;
        if mine.signing_public != self.enclave.signing_public_key().map_err(error)?
            || mine.x25519_public != self.enclave.x25519_public_key().map_err(error)?
            || mine.destination != self.local_address()? || friend.destination != origin
            || friend.signing_public == mine.signing_public || friend.destination == mine.destination
            || friend.signing_public != candidate.signing_public || friend.x25519_public != candidate.x25519_public
            || friend.route_override.is_some() || !origin.ends_with(".b32.i2p") {
            return Err("Reply identity mismatch".into());
        }
        Ok((friend,sent+TTL))
    }

    pub(super) fn link_action(&mut self, action: Action) -> Result<VaultResponse,String> {
        let now = unix_now_secs();
        if let Action::Session(active) = &action {
            self.last_live_session = (*active).then(Instant::now);
            return Ok(VaultResponse::Ok);
        }
        let mut q = self.read_links(now)?;
        match action {
            Action::Session(_) => unreachable!(),
            Action::Status => {
                let pending_count = q.inbox.iter().filter(|o| !o.declined).count();
                return Ok(VaultResponse::LinkStatus {
                    connected: self.last_live_session.is_some_and(|t| t.elapsed() < Duration::from_secs(9)),
                    requests: q.inbox.iter().filter(|o| !o.declined).take(12).map(|o| o.uri.clone()).collect(),
                    waiting: q.replies.iter().map(|r| r.recipient).collect(),
                    requests_full: q.inbox_full || pending_count >= MAX,
                });
            },
            Action::Accept(uri, name) => {
                let inv = parse(&uri)?;
                self.known_friend(&inv)?;
                if q.replies.iter().any(|r| r.recipient == inv.signing_public) {
                    self.save_friend(inv)?;
                    return Ok(VaultResponse::Ok);
                }
                if q.replies.len() >= MAX { return Err("Too many pending invitations.".into()); }
                let reply = self.reply(&inv, name, now)?;
                self.save_friend(inv)?;
                q.replies.push(reply);
            }
            Action::Decide(uri, approve) => {
                let index = q.inbox.iter().position(|o| !o.declined && o.uri == uri)
                    .ok_or("This request is no longer pending.")?;
                if approve {
                    self.save_friend(parse(&uri)?)?;
                    q.inbox.remove(index);
                } else {
                    q.inbox[index].declined = true;
                }
                q.inbox_full = false;
            }
            Action::Receive(origin, packet) => {
                let (inv,expires) = self.verify_reply(&origin, &packet, now)?;
                if self.known_friend(&inv)? { return Ok(VaultResponse::Ok); }
                let uri = inv.compact_uri().map_err(error)?;
                if !q.inbox.iter().any(|o| o.uri == uri) {
                    if q.inbox.len() >= MAX {
                        if let Some((idx, _)) = q
                            .inbox
                            .iter()
                            .enumerate()
                            .filter(|(_, o)| o.declined)
                            .min_by_key(|(_, o)| o.expires)
                        {
                            q.inbox.remove(idx);
                        } else {
                            if !q.inbox_full {
                                q.inbox_full = true;
                                self.write_links(&q)?;
                            }
                            return Err("Request inbox is full; review existing requests first.".into());
                        }
                    }
                    q.inbox.push(Offer { uri, expires, declined:false });
                    q.inbox_full = false;
                    self.write_links(&q)?;
                }
                // Only acknowledge a reply once a human has approved the contact.
                return Err("Awaiting approval".into());
            }
            Action::Next => {
                let Some(reply) = q.replies.iter_mut().filter(|r| r.next <= now)
                    .min_by_key(|r| r.next) else { return Ok(VaultResponse::Ok); };
                let packet = BASE64URL_NOPAD.decode(reply.packet.as_bytes()).map_err(error)?;
                let destination = reply.destination.clone();
                reply.next = now + 30;
                self.write_links(&q)?;
                return Ok(VaultResponse::LinkPacket { destination, packet });
            }
            Action::Delivered(id) => {
                q.replies.retain(|r| r.id != id);
            }
        }
        self.write_links(&q)?;
        Ok(VaultResponse::Ok)
    }
}

pub(super) async fn send_due(tx: &mpsc::Sender<VaultCallItem>, out: &mpsc::Sender<Bus3Message>,
    ids: &mut HashSet<([u8;32],String)>) {
    if let Ok(VaultResponse::LinkPacket { destination, packet }) =
        vault_call(tx,VaultRequest::Links(Action::Next)).await {
        let msg_id = *blake3::hash(&packet).as_bytes();
        if ids.len() >= MAX * 2 { ids.clear(); }
        ids.insert((msg_id,destination.clone()));
        let _ = out.send(Bus3Message::QueueOutbound(OpaquePacket {
            msg_id, destination, route_override:None, ciphertext_frame:packet,
        })).await;
    }
}

pub(super) async fn handle_transport(event: &Bus4Message, tx: &mpsc::Sender<VaultCallItem>,
    out: &mpsc::Sender<Bus3Message>, ids: &mut HashSet<([u8;32],String)>) -> bool {
    let Bus4Message::Transport(event) = event else { return false; };
    match event {
        TransportEvent::InboundCiphertext { receipt_id, peer_destination, msg_id, ciphertext }
            if ciphertext.starts_with(MAGIC) => {
                let mut accepted = false;
                if let Some(origin) = peer_destination && ciphertext.len() <= 8192
                    && blake3::hash(ciphertext).as_bytes() == msg_id {
                    let req = Action::Receive(origin.clone(),ciphertext.clone());
                    accepted = matches!(vault_call(tx,VaultRequest::Links(req)).await,Ok(VaultResponse::Ok));
                }
                let _ = out.send(Bus3Message::InboundDecision { receipt_id:*receipt_id, msg_id:*msg_id, accepted }).await;
                true
            }
        TransportEvent::PeerAcked { msg_id, destination } if ids.remove(&(*msg_id,destination.clone())) => {
            let _ = vault_call(tx,VaultRequest::Links(Action::Delivered(*msg_id))).await;
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn call(s: &mut VaultService, role: VaultCaller, req: VaultRequest) -> VaultResponse {
        let request = VaultRequest::decode(&req.encode().unwrap()).unwrap();
        let response = s.handle_request(role, request).0;
        VaultResponse::decode(&response.encode().unwrap()).unwrap()
    }
    fn account(addr: &str) -> VaultService {
        let mut service = VaultService::new(TarpitPolicy { base_memory_kib:1024,max_memory_kib:4096,base_iterations:1,max_extra_iterations:4,parallelism:1 },Some(LocalStore::open_in_memory().unwrap()),None);
        assert!(matches!(call(&mut service,VaultCaller::Screen,VaultRequest::CreateVault {
            passphrase:b"test passphrase".to_vec(),keyfile:None,enable_totp:false
        }),VaultResponse::VaultIdentity { .. }));
        assert_eq!(call(&mut service,VaultCaller::Network,VaultRequest::StoreTransportDestination {
            local_destination:addr.into(),sam_private_key:b"MockSamPrivateDestinationBase64~-==".to_vec()
        }),VaultResponse::Ok);
        service
    }

    #[test]
    fn one_shared_link_requires_two_decisions_and_survives_retries() {
        use VaultCaller::{Network, Screen};
        use VaultRequest::Links;
        let mut a = account("alice.b32.i2p");
        let mut b = account("bob.b32.i2p");
        let VaultResponse::SignedInviteUri(link) = call(&mut a, Screen, VaultRequest::SignInvite {
            destination:"alice.b32.i2p".into(),nickname_hint:Some("Alice".into()),route_override:None
        }) else { panic!("sign") };
        let document = crate::invitation::encode(&link).unwrap();
        let uri = crate::invitation::decode(&document).unwrap();
        let control = ControlMessage::OpenInvite(uri.clone());
        assert_eq!(ControlMessage::decode(&control.encode().unwrap()).unwrap(),control);
        assert!(a.load_decrypted_contacts().unwrap().is_empty());
        let accept = Links(Action::Accept(uri.clone(),"Bob".into()));
        assert!(matches!(call(&mut a,Screen,accept.clone()),VaultResponse::Error(_)));
        assert!(matches!(call(&mut b,Network,accept.clone()),VaultResponse::Error(_)));
        assert_eq!(call(&mut b,Screen,accept),VaultResponse::Ok);
        assert_eq!(b.load_decrypted_contacts().unwrap()[0].nickname,"Alice");
        let VaultResponse::LinkPacket { destination,packet } = call(&mut b,Network,Links(Action::Next))
            else { panic!("no reply") };
        assert_eq!(destination,"alice.b32.i2p");
        let receive = |src:&str| Links(Action::Receive(src.into(),packet.clone()));
        assert!(matches!(call(&mut a,Network,receive("wrong.b32.i2p")),VaultResponse::Error(_)));
        let mut broken = packet.clone();
        *broken.last_mut().unwrap() ^= 1;
        assert!(matches!(call(&mut a,Network,Links(Action::Receive("bob.b32.i2p".into(),broken))),VaultResponse::Error(_)));
        assert!(a.read_links(unix_now_secs()).unwrap().inbox.is_empty());
        for _ in 0..2 {
            assert!(matches!(call(&mut a,Network,receive("bob.b32.i2p")),VaultResponse::Error(_)));
        }
        let q = a.read_links(unix_now_secs()).unwrap();
        assert_eq!(q.inbox.len(),1);
        assert!(a.load_decrypted_contacts().unwrap().is_empty());
        assert_eq!(call(&mut a,Screen,Links(Action::Status)),VaultResponse::LinkStatus {
            connected: false, requests: vec![q.inbox[0].uri.clone()], waiting: vec![], requests_full: false
        });
        assert!(matches!(call(&mut a,Screen,Links(Action::Session(true))),VaultResponse::Error(_)));
        assert_eq!(call(&mut a,Network,Links(Action::Session(true))),VaultResponse::Ok);
        assert!(matches!(call(&mut a,Screen,Links(Action::Status)),VaultResponse::LinkStatus { connected:true,.. }));
        a.last_live_session = Some(Instant::now() - Duration::from_secs(15));
        let approve = Links(Action::Decide(q.inbox[0].uri.clone(),true));
        assert!(matches!(call(&mut a,Network,approve.clone()),VaultResponse::Error(_)));
        assert_eq!(call(&mut a,Screen,approve),VaultResponse::Ok);
        assert_eq!(call(&mut a,Screen,Links(Action::Status)),VaultResponse::LinkStatus {
            connected: false, requests: vec![], waiting: vec![], requests_full: false
        });
        assert_eq!(a.load_decrypted_contacts().unwrap()[0].nickname,"Bob");
        assert_eq!(call(&mut a,Network,receive("bob.b32.i2p")),VaultResponse::Ok);
        assert_eq!(call(&mut b,Network,Links(Action::Delivered(*blake3::hash(&packet).as_bytes()))),VaultResponse::Ok);
        assert!(b.read_links(unix_now_secs()).unwrap().replies.is_empty());
    }

    #[test]
    fn inbox_full_reclaims_declined_and_reports_full_pending_queue() {
        use VaultCaller::{Network, Screen};
        use VaultRequest::Links;
        let mut a = account("alice.b32.i2p");
        let VaultResponse::SignedInviteUri(link) = call(&mut a, Screen, VaultRequest::SignInvite {
            destination: "alice.b32.i2p".into(), nickname_hint: Some("Alice".into()), route_override: None
        }) else { panic!("sign") };
        let document = crate::invitation::encode(&link).unwrap();
        let uri = crate::invitation::decode(&document).unwrap();

        for i in 0..MAX {
            let addr = format!("peer{i}.b32.i2p");
            let mut peer = account(&addr);
            assert_eq!(call(&mut peer, Screen, Links(Action::Accept(uri.clone(), format!("Peer{i}")))), VaultResponse::Ok);
            let VaultResponse::LinkPacket { packet, .. } = call(&mut peer, Network, Links(Action::Next))
                else { panic!("no reply") };
            assert_eq!(call(&mut a, Network, Links(Action::Receive(addr, packet))), VaultResponse::Error("Awaiting approval".into()));
        }

        let VaultResponse::LinkStatus { requests, requests_full, .. } = call(&mut a, Screen, Links(Action::Status))
            else { panic!("status") };
        assert!(requests_full);
        assert_eq!(requests.len(), 12);

        let mut extra = account("peerextra.b32.i2p");
        assert_eq!(call(&mut extra, Screen, Links(Action::Accept(uri, "Extra".into()))), VaultResponse::Ok);
        let VaultResponse::LinkPacket { packet: extra_packet, .. } = call(&mut extra, Network, Links(Action::Next))
            else { panic!("no extra reply") };
        let VaultResponse::Error(msg) = call(&mut a, Network, Links(Action::Receive("peerextra.b32.i2p".into(), extra_packet.clone())))
            else { panic!("expected full error") };
        assert!(msg.contains("inbox is full"), "{msg}");
        let q = a.read_links(unix_now_secs()).unwrap();
        assert_eq!(q.inbox.len(), MAX);
        assert!(q.inbox_full);

        let declined_uri = q.inbox[0].uri.clone();
        assert_eq!(call(&mut a, Screen, Links(Action::Decide(declined_uri.clone(), false))), VaultResponse::Ok);
        let VaultResponse::LinkStatus { requests_full, .. } = call(&mut a, Screen, Links(Action::Status))
            else { panic!("status after decline") };
        assert!(!requests_full);

        assert_eq!(
            call(&mut a, Network, Links(Action::Receive("peerextra.b32.i2p".into(), extra_packet))),
            VaultResponse::Error("Awaiting approval".into())
        );
        let q = a.read_links(unix_now_secs()).unwrap();
        assert_eq!(q.inbox.len(), MAX);
        assert!(!q.inbox.iter().any(|o| o.uri == declined_uri));
        assert!(q.inbox.iter().all(|o| !o.declined));
        let VaultResponse::LinkStatus { requests_full, .. } = call(&mut a, Screen, Links(Action::Status))
            else { panic!("status after reclaim") };
        assert!(requests_full);
    }
}

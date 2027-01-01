//! Receipt facts shared by routes of a BGP session. The source can publish
//! new policy settings while these attributes still belong to an older input.

use super::*;

/// The aggregate compares speakers, including the instance and reflection
/// domain. It does not distinguish successive connections of one speaker.
pub const BGP_PEER_SIZE: usize = 40;

/// Role in the relation with the neighbor, RFC 9234.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum BgpRole {
    Provider = 0,
    RsServer = 1,
    RsClient = 2,
    Customer = 3,
    Peer = 4,
}
impl BgpRole {
    /// May the neighbor have the given role?
    pub fn matches(self, neighbor: u8) -> bool {
        let expected = match self {
            BgpRole::Provider => BgpRole::Customer,
            BgpRole::Customer => BgpRole::Provider,
            BgpRole::RsServer => BgpRole::RsClient,
            BgpRole::RsClient => BgpRole::RsServer,
            BgpRole::Peer => BgpRole::Peer,
        };
        neighbor == expected as u8
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BgpInput {
    pub proto: ProtoId,
    /// Number of the established session within this protocol instance.
    pub session: u64,
    pub remote_as: u32,
    /// The effective local setting, even when the neighbor sent no role.
    pub local_role: Option<BgpRole>,
    pub roles_negotiated: bool,
    /// iBGP or eBGP within the confederation.
    pub is_interior: bool,
    pub afi: u16,
    pub safi: u8,
    pub path_id: Option<u32>,
}

/// Shared value of [`EA_BGP_INPUT`]. The role uses the RFC 9234 code.
pub fn bgp_input_data(
    peer: &[u8; BGP_PEER_SIZE],
    session: u64,
    local_role: Option<BgpRole>,
    roles_negotiated: bool,
    is_interior: bool,
) -> Adata {
    let facts = [local_role.map_or(u8::MAX, |r| r as u8), u8::from(roles_negotiated), u8::from(is_interior)];
    Adata::concat([peer, &session.to_be_bytes(), &facts])
}

impl Rte {
    /// The original session and NLRI identity. Never consult the current
    /// [`RteSrc::info`] or infer a path identifier from the export number.
    pub fn bgp_input(&self) -> Option<BgpInput> {
        let (afi, safi) = self.src.bgp_family()?;
        let data = self.attrs.eattrs.get_data(EA_BGP_INPUT)?;
        let (peer, facts) = data.split_first_chunk::<BGP_PEER_SIZE>()?;
        let (session, flags) = facts.split_first_chunk::<8>()?;
        let &[role, negotiated, interior] = flags else { return None };
        let session = u64::from_be_bytes(*session);
        if session == 0 || peer[..8] != self.src.proto.identity().to_be_bytes() {
            return None;
        }
        let local_role = match role {
            0 => Some(BgpRole::Provider),
            1 => Some(BgpRole::RsServer),
            2 => Some(BgpRole::RsClient),
            3 => Some(BgpRole::Customer),
            4 => Some(BgpRole::Peer),
            u8::MAX => None,
            _ => return None,
        };
        Some(BgpInput {
            proto: self.src.proto,
            session,
            remote_as: u32::from_be_bytes(peer[8..12].try_into().unwrap()),
            local_role,
            roles_negotiated: negotiated != 0,
            is_interior: interior != 0,
            afi,
            safi,
            path_id: self.src.bgp_path_id(),
        })
    }
}

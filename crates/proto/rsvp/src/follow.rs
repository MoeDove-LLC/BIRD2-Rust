//! Who is the next router of a path, and what is left of the explicit route for it (RFC 3209 4.3.4).

use crate::packet::{Error, Prefix, Step, Steps};
use bird_lib::Ip4;

/// An address on one of our links.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct NextHop {
    pub iface: u32,
    pub address: Ip4,
}

/// Where a path goes from here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Next {
    /// It ends here.
    Egress,
    Hop(NextHop),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Decision {
    pub next: Next,
    /// The explicit route for the next router, `None` when it is finished.
    pub route: Option<Vec<u8>>,
    /// The network to which a way was looked for. Another way there changes the decision.
    pub asked: Option<Prefix>,
}
impl Decision {
    pub const EGRESS: Decision = Decision { next: Next::Egress, route: None, asked: None };
}

/// Why there is no next router.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BadRoute<'a> {
    pub error: Error,
    /// The route from the step on which is not known. PathErr has to return it (4.3.6).
    pub rest: Option<&'a [u8]>,
}
impl From<Error> for BadRoute<'_> {
    fn from(error: Error) -> Self {
        BadRoute { error, rest: None }
    }
}

/// Everything which a decision depends on, except for the route.
pub struct Position<'a> {
    pub endpoint: Ip4,
    /// We have made the route, so it does not begin with us.
    pub is_ingress: bool,
    /// Is one of our addresses in this network? All of them count, not just that of the link (4.3.3.2).
    pub is_ours: &'a dyn Fn(&Prefix) -> bool,
    /// The next router for an address in this network.
    pub way: &'a mut dyn FnMut(Prefix, Ask) -> Option<NextHop>,
}

/// Which router is looked for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ask {
    /// See [`crate::Outside::ways`].
    Way,
    /// See [`crate::Outside::neighbors`].
    Neighbor,
    /// The first one on the way, unless somebody else is known to have the address.
    Perhaps,
}

impl Position<'_> {
    /// Process the contents of an EXPLICIT_ROUTE object, or find the next router without one. The numbers are
    /// those of 4.3.4.1.
    pub fn follow<'r>(&mut self, route: Option<&'r [u8]>) -> Result<Decision, BadRoute<'r>> {
        let Some(octets) = route else { return self.follow_igp() };
        let mut steps = Steps::new(octets).ok_or(Error::BAD_ROUTE)?;
        // The last step which contains us, with everything behind it.
        let mut present: Option<(Prefix, &[u8])> = None;
        loop {
            let rest = steps.octets();
            match steps.next() {
                Some(Step::Unknown) => {
                    return Err(BadRoute { error: Error::BAD_ROUTE, rest: Some(rest) });
                }
                // 1 and 3: we are in the first step and may be in more of them.
                Some(Step::Node { to, .. }) if (self.is_ours)(&to) => present = Some((to, rest)),
                Some(_) if present.is_none() && !self.is_ingress => return Err(Error::BAD_FIRST_NODE.into()),
                Some(step) => return Ok(self.follow_step(step, rest, present)?),
                None if octets.is_empty() => return Err(Error::BAD_ROUTE.into()),
                // 2: this was the last step.
                None => return self.follow_igp(),
            }
        }
    }

    fn follow_igp<'r>(&mut self) -> Result<Decision, BadRoute<'r>> {
        let endpoint = Prefix::host(self.endpoint);
        if (self.is_ours)(&endpoint) {
            return Ok(Decision::EGRESS);
        }
        let hop = (self.way)(endpoint, Ask::Way).ok_or(Error::NO_ROUTE)?;
        Ok(Decision { next: Next::Hop(hop), route: None, asked: Some(endpoint) })
    }

    /// 4 to 6: go to the first step which does not contain us. `rest` begins with it.
    fn follow_step(
        &mut self,
        step: Step,
        rest: &[u8],
        present: Option<(Prefix, &[u8])>,
    ) -> Result<Decision, Error> {
        let error = if step.is_loose() { Error::BAD_LOOSE_NODE } else { Error::BAD_STRICT_NODE };
        let Step::Node { to, loose } = step else { return Err(error) };
        let neighbor = if loose { None } else { (self.way)(to, Ask::Neighbor) };
        if let Some(hop) = neighbor {
            // 4: the next router belongs to the next step.
            return Ok(Decision { next: Next::Hop(hop), route: Some(rest.to_vec()), asked: Some(to) });
        }
        let hop = (self.way)(to, Ask::Way).ok_or(error)?;
        let route = match present.filter(|(p, _)| p.contains(hop.address)) {
            _ if to.contains(hop.address) => rest.to_vec(),
            // 5: the next router is in the same abstract node as we are.
            Some((_, from_here)) => from_here.to_vec(),
            // 5b and 6: any router may stand between, and it has to find itself in the route.
            None if loose => {
                let mut route = Vec::with_capacity(8 + rest.len());
                Step::strict(hop.address).push(&mut route);
                route.extend_from_slice(rest);
                route
            }
            // 5a: nobody may stand between.
            None if (self.way)(to, Ask::Perhaps) == Some(hop) => rest.to_vec(),
            None => return Err(error),
        };
        Ok(Decision { next: Next::Hop(hop), route: Some(route), asked: Some(to) })
    }
}

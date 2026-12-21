//! Protocol versions and their negotiation (README §7.2, ADR 0017).

use std::fmt;

use serde::{Deserialize, Serialize};

/// A wire protocol version. Bumped only for changes that old peers cannot
/// understand; additive features use [`crate::Capabilities`] instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProtocolVersion(pub u16);

impl ProtocolVersion {
    /// The newest version this build speaks.
    pub const CURRENT: Self = Self(1);
    /// The oldest version this build still accepts.
    pub const MIN_SUPPORTED: Self = Self(1);
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// An inclusive range of protocol versions that one side speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRange {
    /// Oldest supported version.
    pub min: ProtocolVersion,
    /// Newest supported version.
    pub max: ProtocolVersion,
}

impl VersionRange {
    /// The range this build speaks.
    pub const OURS: Self = Self {
        min: ProtocolVersion::MIN_SUPPORTED,
        max: ProtocolVersion::CURRENT,
    };

    /// Creates a range. `min` must not be greater than `max`.
    pub const fn new(min: u16, max: u16) -> Self {
        Self {
            min: ProtocolVersion(min),
            max: ProtocolVersion(max),
        }
    }

    /// Picks the newest version both ranges contain.
    pub fn negotiate(self, theirs: VersionRange) -> Result<ProtocolVersion, VersionMismatch> {
        let max = self.max.min(theirs.max);
        let min = self.min.max(theirs.min);
        if theirs.min > theirs.max || min > max {
            Err(VersionMismatch { ours: self, theirs })
        } else {
            Ok(max)
        }
    }
}

impl fmt::Display for VersionRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.min == self.max {
            write!(f, "{}", self.min)
        } else {
            write!(f, "{} to {}", self.min, self.max)
        }
    }
}

/// The two sides share no protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionMismatch {
    /// What this device speaks.
    pub ours: VersionRange,
    /// What the other device speaks.
    pub theirs: VersionRange,
}

impl VersionMismatch {
    /// Which side has to update to fix the mismatch.
    pub fn outdated_side(&self) -> OutdatedSide {
        if self.ours.max < self.theirs.min {
            OutdatedSide::ThisDevice
        } else {
            OutdatedSide::OtherDevice
        }
    }
}

/// Which side of a version mismatch is too old.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutdatedSide {
    /// This device must be updated.
    ThisDevice,
    /// The other device must be updated.
    OtherDevice,
}

impl fmt::Display for VersionMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "incompatible Hopdir versions: this device speaks protocol {}, the other device speaks protocol {}. ",
            self.ours, self.theirs
        )?;
        match self.outdated_side() {
            OutdatedSide::ThisDevice => write!(f, "Update Hopdir on this device."),
            OutdatedSide::OtherDevice => write!(f, "Update Hopdir on the other device."),
        }
    }
}

impl std::error::Error for VersionMismatch {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_newest_common_version() {
        let ours = VersionRange::new(1, 3);
        assert_eq!(
            ours.negotiate(VersionRange::new(2, 5)),
            Ok(ProtocolVersion(3))
        );
        assert_eq!(
            ours.negotiate(VersionRange::new(1, 1)),
            Ok(ProtocolVersion(1))
        );
        assert_eq!(
            ours.negotiate(VersionRange::new(3, 3)),
            Ok(ProtocolVersion(3))
        );
    }

    #[test]
    fn no_overlap_is_a_mismatch_with_a_clear_message() {
        let ours = VersionRange::new(1, 1);
        let err = ours.negotiate(VersionRange::new(2, 3)).unwrap_err();
        assert_eq!(err.outdated_side(), OutdatedSide::ThisDevice);
        assert_eq!(
            err.to_string(),
            "incompatible Hopdir versions: this device speaks protocol 1, the other device speaks protocol 2 to 3. Update Hopdir on this device."
        );

        let err = VersionRange::new(4, 5)
            .negotiate(VersionRange::new(1, 2))
            .unwrap_err();
        assert_eq!(err.outdated_side(), OutdatedSide::OtherDevice);
        assert!(
            err.to_string()
                .ends_with("Update Hopdir on the other device.")
        );
    }

    #[test]
    fn inverted_range_from_peer_is_rejected() {
        assert!(
            VersionRange::new(1, 5)
                .negotiate(VersionRange::new(3, 2))
                .is_err()
        );
    }
}

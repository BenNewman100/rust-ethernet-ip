//! Logical EPath segment builders using 8-bit (padded) addressing.
//!
//! CIP request paths are sequences of segments. The logical segments below
//! cover the addressing that generic CIP objects need — class, instance,
//! attribute, and connection point — in their 8-bit form, where each segment
//! is a type byte followed by a single address byte.
//!
//! Symbolic (tag-name) paths used by Logix controllers are built elsewhere;
//! these helpers are for the numbered object model that remote-I/O adapters
//! and other non-Logix CIP devices expose.

/// 8-bit logical Class segment type byte.
pub const LOGICAL_CLASS_8BIT: u8 = 0x20;
/// 8-bit logical Instance segment type byte.
pub const LOGICAL_INSTANCE_8BIT: u8 = 0x24;
/// 8-bit logical Attribute segment type byte.
pub const LOGICAL_ATTRIBUTE_8BIT: u8 = 0x30;
/// 8-bit logical Connection Point segment type byte.
///
/// Distinct from an Instance segment: a Connection Point names the data
/// endpoint an I/O connection binds to. Assembly-object connection paths use
/// this segment rather than `0x24`.
pub const LOGICAL_CONNECTION_POINT_8BIT: u8 = 0x2C;

/// Builds a path addressing a class only: `20 <class>`.
#[must_use]
pub fn logical_class(class: u8) -> Vec<u8> {
    vec![LOGICAL_CLASS_8BIT, class]
}

/// Builds a path addressing a class and instance: `20 <class> 24 <instance>`.
#[must_use]
pub fn logical_class_instance(class: u8, instance: u8) -> Vec<u8> {
    vec![LOGICAL_CLASS_8BIT, class, LOGICAL_INSTANCE_8BIT, instance]
}

/// Builds a path addressing a class, instance, and attribute:
/// `20 <class> 24 <instance> 30 <attribute>`.
#[must_use]
pub fn logical_class_instance_attribute(class: u8, instance: u8, attribute: u8) -> Vec<u8> {
    vec![
        LOGICAL_CLASS_8BIT,
        class,
        LOGICAL_INSTANCE_8BIT,
        instance,
        LOGICAL_ATTRIBUTE_8BIT,
        attribute,
    ]
}

/// Builds a single 8-bit Connection Point segment: `2C <connection_point>`.
#[must_use]
pub fn logical_connection_point(connection_point: u8) -> Vec<u8> {
    vec![LOGICAL_CONNECTION_POINT_8BIT, connection_point]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::parse_hex;

    #[test]
    fn class_segment_addresses_the_class_alone() {
        assert_eq!(logical_class(0x04), parse_hex("20 04"));
    }

    #[test]
    fn class_instance_segment_addresses_the_connection_manager() {
        assert_eq!(logical_class_instance(0x06, 0x01), parse_hex("20 06 24 01"));
    }

    #[test]
    fn class_instance_attribute_segment_matches_the_bench_path() {
        // The 750-363's I/O-error-reaction setting: class 0x64,
        // instance 1, attribute 11.
        assert_eq!(
            logical_class_instance_attribute(0x64, 0x01, 0x0B),
            parse_hex("20 64 24 01 30 0B")
        );
    }

    #[test]
    fn connection_point_segment_differs_from_an_instance_segment() {
        assert_eq!(logical_connection_point(104), parse_hex("2C 68"));
        assert_ne!(
            logical_connection_point(104),
            vec![LOGICAL_INSTANCE_8BIT, 104]
        );
    }

    #[test]
    fn every_logical_path_is_word_aligned() {
        assert!(logical_class(0x04).len().is_multiple_of(2));
        assert!(logical_class_instance(0x06, 0x01).len().is_multiple_of(2));
        assert!(
            logical_class_instance_attribute(0x64, 0x01, 0x0B)
                .len()
                .is_multiple_of(2)
        );
    }
}

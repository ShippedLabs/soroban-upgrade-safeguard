// SPDX-License-Identifier: MIT

//! Versioned registry mapping recognized Soroban host imports to protocol
//! capability metadata.
//!
//! WASM modules compiled against the Soroban SDK import a fixed set of host
//! functions. Each one is identified on the wire by a short `(module, name)`
//! pair (for example `("l", "_")` is `put_contract_data`), and each one
//! became available at a specific Stellar protocol version. A contract that
//! newly imports a host function raises the *minimum* protocol version the
//! target network must support before the upgrade can run there.
//!
//! [`REGISTRY`] is generated from the authoritative source of truth for this
//! mapping, `soroban-env-common/env.json` in the
//! [`stellar/rs-soroban-env`](https://github.com/stellar/rs-soroban-env)
//! repository, which the Stellar core team maintains as host functions are
//! added, deprecated, or version-gated. See `docs/capability-registry.md`
//! for the process to regenerate it when a new protocol ships.
//!
//! Any `(module, name)` pair not present in [`REGISTRY`] is unrecognized —
//! it is surfaced to the user as-is and is never assigned a guessed protocol
//! requirement. Unrecognized imports are common: they cover host functions
//! added after this registry was last regenerated, and non-Soroban or
//! provider-specific imports a custom toolchain may introduce.

/// Bumped whenever [`REGISTRY`]'s data changes (entries added, removed, or
/// their `min_protocol` corrected). Consumers that cache classification
/// results keyed by capability id should treat a version change as a cache
/// invalidation signal.
pub const REGISTRY_VERSION: u32 = 1;

/// The Stellar protocol version at which the Soroban host function
/// interface first became available (Soroban's mainnet launch protocol).
/// [`REGISTRY`] entries whose upstream definition carries no explicit
/// `min_supported_protocol` became available at this baseline.
pub const BASELINE_PROTOCOL: u32 = 20;

/// A grouping of related host imports, matching the module namespaces the
/// Soroban host environment exports functions under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CapabilityGroup {
    /// Transaction/ledger context: diagnostics, protocol and ledger info,
    /// contract events, structural value comparison.
    Context,
    /// 128/256-bit integer object arithmetic.
    Int,
    /// Map object construction, access, and (de)serialization.
    Map,
    /// Vec object construction, access, and (de)serialization.
    Vec,
    /// Contract instance/data storage, TTL extension, and contract
    /// creation/upload.
    Ledger,
    /// Cross-contract invocation.
    Call,
    /// Bytes/String buffer construction, access, and (de)serialization.
    Buf,
    /// Hashing, signature verification, and key recovery.
    Crypto,
    /// Address object construction, authorization checks, and inspection.
    Address,
    /// Pseudo-random number generation seeded from the transaction.
    Prng,
}

impl CapabilityGroup {
    pub fn as_str(self) -> &'static str {
        match self {
            CapabilityGroup::Context => "Context",
            CapabilityGroup::Int => "Integer",
            CapabilityGroup::Map => "Map",
            CapabilityGroup::Vec => "Vec",
            CapabilityGroup::Ledger => "Ledger/Storage",
            CapabilityGroup::Call => "Cross-Contract Call",
            CapabilityGroup::Buf => "Buffer/Bytes",
            CapabilityGroup::Crypto => "Crypto",
            CapabilityGroup::Address => "Address",
            CapabilityGroup::Prng => "PRNG",
        }
    }
}

/// Protocol capability metadata for one recognized Soroban host import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostImportCapability {
    /// The WASM import module string as it appears on the wire (e.g. `"l"`).
    pub module: &'static str,
    /// The WASM import name string as it appears on the wire (e.g. `"_"`).
    pub name: &'static str,
    /// The descriptive host function name (e.g. `"put_contract_data"`).
    pub function: &'static str,
    /// A stable identifier for this capability, independent of the terse
    /// wire encoding: `"{module}.{function}"` (e.g. `"ledger.put_contract_data"`).
    pub capability_id: &'static str,
    /// The capability group this import belongs to.
    pub group: CapabilityGroup,
    /// The minimum Stellar protocol version on which this import is
    /// available.
    pub min_protocol: u32,
    /// Upstream documentation for this host function.
    pub docs: &'static str,
}

// Generated from stellar/rs-soroban-env `soroban-env-common/env.json`.
// See docs/capability-registry.md for the update process.
pub const REGISTRY: &[HostImportCapability] = &[
    HostImportCapability {
        module: "x",
        name: "0",
        function: "obj_cmp",
        capability_id: "context.obj_cmp",
        group: CapabilityGroup::Context,
        min_protocol: 20,
        docs: "Compare two objects, or at least one object to a non-object, structurally. Returns -1 if a<b, 1 if a>b, or 0 if a==b.",
    },
    HostImportCapability {
        module: "x",
        name: "1",
        function: "contract_event",
        capability_id: "context.contract_event",
        group: CapabilityGroup::Context,
        min_protocol: 20,
        docs: "Records a contract event. `topics` is expected to be a `SCVec`. Event size is limited by network configuration.",
    },
    HostImportCapability {
        module: "x",
        name: "2",
        function: "get_ledger_version",
        capability_id: "context.get_ledger_version",
        group: CapabilityGroup::Context,
        min_protocol: 20,
        docs: "Return the protocol version of the current ledger as a u32.",
    },
    HostImportCapability {
        module: "x",
        name: "3",
        function: "get_ledger_sequence",
        capability_id: "context.get_ledger_sequence",
        group: CapabilityGroup::Context,
        min_protocol: 20,
        docs: "Return the sequence number of the current ledger as a u32.",
    },
    HostImportCapability {
        module: "x",
        name: "4",
        function: "get_ledger_timestamp",
        capability_id: "context.get_ledger_timestamp",
        group: CapabilityGroup::Context,
        min_protocol: 20,
        docs: "Return the timestamp number of the current ledger as a u64.",
    },
    HostImportCapability {
        module: "x",
        name: "5",
        function: "fail_with_error",
        capability_id: "context.fail_with_error",
        group: CapabilityGroup::Context,
        min_protocol: 20,
        docs: "Causes the currently executing contract to fail immediately with a provided error code, which must be of error-type `ScErrorType::Contract`. Does not actually return.",
    },
    HostImportCapability {
        module: "x",
        name: "6",
        function: "get_ledger_network_id",
        capability_id: "context.get_ledger_network_id",
        group: CapabilityGroup::Context,
        min_protocol: 20,
        docs: "Return the network id (sha256 hash of network passphrase) of the current ledger as `Bytes`. The value is always 32 bytes in length.",
    },
    HostImportCapability {
        module: "x",
        name: "7",
        function: "get_current_contract_address",
        capability_id: "context.get_current_contract_address",
        group: CapabilityGroup::Context,
        min_protocol: 20,
        docs: "Get the Address object for the current contract.",
    },
    HostImportCapability {
        module: "x",
        name: "8",
        function: "get_max_live_until_ledger",
        capability_id: "context.get_max_live_until_ledger",
        group: CapabilityGroup::Context,
        min_protocol: 20,
        docs: "Returns the max ledger sequence that an entry can live to (inclusive).",
    },
    HostImportCapability {
        module: "x",
        name: "_",
        function: "log_from_linear_memory",
        capability_id: "context.log_from_linear_memory",
        group: CapabilityGroup::Context,
        min_protocol: 20,
        docs: "Emit a diagnostic event containing a message and sequence of `Val`s.",
    },
    HostImportCapability {
        module: "i",
        name: "0",
        function: "obj_to_u64",
        capability_id: "int.obj_to_u64",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Convert an object containing a `u64` to a `u64`.",
    },
    HostImportCapability {
        module: "i",
        name: "1",
        function: "obj_from_i64",
        capability_id: "int.obj_from_i64",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Convert an `i64` to an object containing an `i64`.",
    },
    HostImportCapability {
        module: "i",
        name: "2",
        function: "obj_to_i64",
        capability_id: "int.obj_to_i64",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Convert an object containing an `i64` to an `i64`.",
    },
    HostImportCapability {
        module: "i",
        name: "3",
        function: "obj_from_u128_pieces",
        capability_id: "int.obj_from_u128_pieces",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Convert the high and low 64-bit words of a u128 to an object containing a u128.",
    },
    HostImportCapability {
        module: "i",
        name: "4",
        function: "obj_to_u128_lo64",
        capability_id: "int.obj_to_u128_lo64",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Extract the low 64 bits from an object containing a u128.",
    },
    HostImportCapability {
        module: "i",
        name: "5",
        function: "obj_to_u128_hi64",
        capability_id: "int.obj_to_u128_hi64",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Extract the high 64 bits from an object containing a u128.",
    },
    HostImportCapability {
        module: "i",
        name: "6",
        function: "obj_from_i128_pieces",
        capability_id: "int.obj_from_i128_pieces",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Convert the high and low 64-bit words of an i128 to an object containing an i128.",
    },
    HostImportCapability {
        module: "i",
        name: "7",
        function: "obj_to_i128_lo64",
        capability_id: "int.obj_to_i128_lo64",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Extract the low 64 bits from an object containing an i128.",
    },
    HostImportCapability {
        module: "i",
        name: "8",
        function: "obj_to_i128_hi64",
        capability_id: "int.obj_to_i128_hi64",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Extract the high 64 bits from an object containing an i128.",
    },
    HostImportCapability {
        module: "i",
        name: "9",
        function: "obj_from_u256_pieces",
        capability_id: "int.obj_from_u256_pieces",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Convert the four 64-bit words of a u256 (big-endian) to an object containing a u256.",
    },
    HostImportCapability {
        module: "i",
        name: "A",
        function: "i256_pow",
        capability_id: "int.i256_pow",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked exponentiation. Computes `lhs.exp(rhs)`, returning `ScError` if overflow occurred.",
    },
    HostImportCapability {
        module: "i",
        name: "B",
        function: "i256_shl",
        capability_id: "int.i256_shl",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked shift left. Computes `lhs << rhs`, returning `ScError` if `rhs` is larger than or equal to the number of bits in `lhs`.",
    },
    HostImportCapability {
        module: "i",
        name: "C",
        function: "i256_shr",
        capability_id: "int.i256_shr",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked shift right. Computes `lhs >> rhs`, returning `ScError` if `rhs` is larger than or equal to the number of bits in `lhs`.",
    },
    HostImportCapability {
        module: "i",
        name: "D",
        function: "timepoint_obj_from_u64",
        capability_id: "int.timepoint_obj_from_u64",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Convert a `u64` to a `Timepoint` object.",
    },
    HostImportCapability {
        module: "i",
        name: "E",
        function: "timepoint_obj_to_u64",
        capability_id: "int.timepoint_obj_to_u64",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Convert a `Timepoint` object to a `u64`.",
    },
    HostImportCapability {
        module: "i",
        name: "F",
        function: "duration_obj_from_u64",
        capability_id: "int.duration_obj_from_u64",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Convert a `u64` to a `Duration` object.",
    },
    HostImportCapability {
        module: "i",
        name: "G",
        function: "duration_obj_to_u64",
        capability_id: "int.duration_obj_to_u64",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Convert a `Duration` object a `u64`.",
    },
    HostImportCapability {
        module: "i",
        name: "H",
        function: "u256_checked_add",
        capability_id: "int.u256_checked_add",
        group: CapabilityGroup::Int,
        min_protocol: 26,
        docs: "Performs checked addition. Computes `lhs + rhs`, returning `Void` if overflow occurred, otherwise returns `U256Val`.",
    },
    HostImportCapability {
        module: "i",
        name: "I",
        function: "u256_checked_sub",
        capability_id: "int.u256_checked_sub",
        group: CapabilityGroup::Int,
        min_protocol: 26,
        docs: "Performs checked subtraction. Computes `lhs - rhs`, returning `Void` if overflow occurred, otherwise returns `U256Val`.",
    },
    HostImportCapability {
        module: "i",
        name: "J",
        function: "u256_checked_mul",
        capability_id: "int.u256_checked_mul",
        group: CapabilityGroup::Int,
        min_protocol: 26,
        docs: "Performs checked multiplication. Computes `lhs * rhs`, returning `Void` if overflow occurred, otherwise returns `U256Val`.",
    },
    HostImportCapability {
        module: "i",
        name: "K",
        function: "u256_checked_pow",
        capability_id: "int.u256_checked_pow",
        group: CapabilityGroup::Int,
        min_protocol: 26,
        docs: "Performs checked exponentiation. Computes `lhs.exp(rhs)`, returning `Void` if overflow occurred, otherwise returns `U256Val`.",
    },
    HostImportCapability {
        module: "i",
        name: "L",
        function: "i256_checked_add",
        capability_id: "int.i256_checked_add",
        group: CapabilityGroup::Int,
        min_protocol: 26,
        docs: "Performs checked addition. Computes `lhs + rhs`, returning `Void` if overflow occurred, otherwise returns `I256Val`.",
    },
    HostImportCapability {
        module: "i",
        name: "M",
        function: "i256_checked_sub",
        capability_id: "int.i256_checked_sub",
        group: CapabilityGroup::Int,
        min_protocol: 26,
        docs: "Performs checked subtraction. Computes `lhs - rhs`, returning `Void` if overflow occurred, otherwise returns `I256Val`.",
    },
    HostImportCapability {
        module: "i",
        name: "N",
        function: "i256_checked_mul",
        capability_id: "int.i256_checked_mul",
        group: CapabilityGroup::Int,
        min_protocol: 26,
        docs: "Performs checked multiplication. Computes `lhs * rhs`, returning `Void` if overflow occurred, otherwise returns `I256Val`.",
    },
    HostImportCapability {
        module: "i",
        name: "O",
        function: "i256_checked_pow",
        capability_id: "int.i256_checked_pow",
        group: CapabilityGroup::Int,
        min_protocol: 26,
        docs: "Performs checked exponentiation. Computes `lhs.exp(rhs)`, returning `Void` if overflow occurred, otherwise returns `I256Val`.",
    },
    HostImportCapability {
        module: "i",
        name: "_",
        function: "obj_from_u64",
        capability_id: "int.obj_from_u64",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Convert a `u64` to an object containing a `u64`.",
    },
    HostImportCapability {
        module: "i",
        name: "a",
        function: "u256_val_from_be_bytes",
        capability_id: "int.u256_val_from_be_bytes",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Create a U256 `Val` from its representation as a byte array in big endian.",
    },
    HostImportCapability {
        module: "i",
        name: "b",
        function: "u256_val_to_be_bytes",
        capability_id: "int.u256_val_to_be_bytes",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Return the memory representation of this U256 `Val` as a byte array in big endian byte order.",
    },
    HostImportCapability {
        module: "i",
        name: "c",
        function: "obj_to_u256_hi_hi",
        capability_id: "int.obj_to_u256_hi_hi",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Extract the highest 64-bits (bits 192-255) from an object containing a u256.",
    },
    HostImportCapability {
        module: "i",
        name: "d",
        function: "obj_to_u256_hi_lo",
        capability_id: "int.obj_to_u256_hi_lo",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Extract bits 128-191 from an object containing a u256.",
    },
    HostImportCapability {
        module: "i",
        name: "e",
        function: "obj_to_u256_lo_hi",
        capability_id: "int.obj_to_u256_lo_hi",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Extract bits 64-127 from an object containing a u256.",
    },
    HostImportCapability {
        module: "i",
        name: "f",
        function: "obj_to_u256_lo_lo",
        capability_id: "int.obj_to_u256_lo_lo",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Extract the lowest 64-bits (bits 0-63) from an object containing a u256.",
    },
    HostImportCapability {
        module: "i",
        name: "g",
        function: "obj_from_i256_pieces",
        capability_id: "int.obj_from_i256_pieces",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Convert the four 64-bit words of an i256 (big-endian) to an object containing an i256.",
    },
    HostImportCapability {
        module: "i",
        name: "h",
        function: "i256_val_from_be_bytes",
        capability_id: "int.i256_val_from_be_bytes",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Create a I256 `Val` from its representation as a byte array in big endian.",
    },
    HostImportCapability {
        module: "i",
        name: "i",
        function: "i256_val_to_be_bytes",
        capability_id: "int.i256_val_to_be_bytes",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Return the memory representation of this I256 `Val` as a byte array in big endian byte order.",
    },
    HostImportCapability {
        module: "i",
        name: "j",
        function: "obj_to_i256_hi_hi",
        capability_id: "int.obj_to_i256_hi_hi",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Extract the highest 64-bits (bits 192-255) from an object containing an i256.",
    },
    HostImportCapability {
        module: "i",
        name: "k",
        function: "obj_to_i256_hi_lo",
        capability_id: "int.obj_to_i256_hi_lo",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Extract bits 128-191 from an object containing an i256.",
    },
    HostImportCapability {
        module: "i",
        name: "l",
        function: "obj_to_i256_lo_hi",
        capability_id: "int.obj_to_i256_lo_hi",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Extract bits 64-127 from an object containing an i256.",
    },
    HostImportCapability {
        module: "i",
        name: "m",
        function: "obj_to_i256_lo_lo",
        capability_id: "int.obj_to_i256_lo_lo",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Extract the lowest 64-bits (bits 0-63) from an object containing an i256.",
    },
    HostImportCapability {
        module: "i",
        name: "n",
        function: "u256_add",
        capability_id: "int.u256_add",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked integer addition. Computes `lhs + rhs`, returning `ScError` if overflow occurred.",
    },
    HostImportCapability {
        module: "i",
        name: "o",
        function: "u256_sub",
        capability_id: "int.u256_sub",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked integer subtraction. Computes `lhs - rhs`, returning `ScError` if overflow occurred.",
    },
    HostImportCapability {
        module: "i",
        name: "p",
        function: "u256_mul",
        capability_id: "int.u256_mul",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked integer multiplication. Computes `lhs * rhs`, returning `ScError` if overflow occurred.",
    },
    HostImportCapability {
        module: "i",
        name: "q",
        function: "u256_div",
        capability_id: "int.u256_div",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked integer division. Computes `lhs / rhs`, returning `ScError` if `rhs == 0` or overflow occurred.",
    },
    HostImportCapability {
        module: "i",
        name: "r",
        function: "u256_rem_euclid",
        capability_id: "int.u256_rem_euclid",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked Euclidean modulo. Computes `lhs % rhs`, returning `ScError` if `rhs == 0` or overflow occurred.",
    },
    HostImportCapability {
        module: "i",
        name: "s",
        function: "u256_pow",
        capability_id: "int.u256_pow",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked exponentiation. Computes `lhs.exp(rhs)`, returning `ScError` if overflow occurred.",
    },
    HostImportCapability {
        module: "i",
        name: "t",
        function: "u256_shl",
        capability_id: "int.u256_shl",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked shift left. Computes `lhs << rhs`, returning `ScError` if `rhs` is larger than or equal to the number of bits in `lhs`.",
    },
    HostImportCapability {
        module: "i",
        name: "u",
        function: "u256_shr",
        capability_id: "int.u256_shr",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked shift right. Computes `lhs >> rhs`, returning `ScError` if `rhs` is larger than or equal to the number of bits in `lhs`.",
    },
    HostImportCapability {
        module: "i",
        name: "v",
        function: "i256_add",
        capability_id: "int.i256_add",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked integer addition. Computes `lhs + rhs`, returning `ScError` if overflow occurred.",
    },
    HostImportCapability {
        module: "i",
        name: "w",
        function: "i256_sub",
        capability_id: "int.i256_sub",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked integer subtraction. Computes `lhs - rhs`, returning `ScError` if overflow occurred.",
    },
    HostImportCapability {
        module: "i",
        name: "x",
        function: "i256_mul",
        capability_id: "int.i256_mul",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked integer multiplication. Computes `lhs * rhs`, returning `ScError` if overflow occurred.",
    },
    HostImportCapability {
        module: "i",
        name: "y",
        function: "i256_div",
        capability_id: "int.i256_div",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked integer division. Computes `lhs / rhs`, returning `ScError` if `rhs == 0` or overflow occurred.",
    },
    HostImportCapability {
        module: "i",
        name: "z",
        function: "i256_rem_euclid",
        capability_id: "int.i256_rem_euclid",
        group: CapabilityGroup::Int,
        min_protocol: 20,
        docs: "Performs checked Euclidean modulo. Computes `lhs % rhs`, returning `ScError` if `rhs == 0` or overflow occurred.",
    },
    HostImportCapability {
        module: "m",
        name: "0",
        function: "map_put",
        capability_id: "map.map_put",
        group: CapabilityGroup::Map,
        min_protocol: 20,
        docs: "Insert a key/value mapping into an existing map, and return the map object handle. If the map already has a mapping for the given key, the previous value is overwritten.",
    },
    HostImportCapability {
        module: "m",
        name: "1",
        function: "map_get",
        capability_id: "map.map_get",
        group: CapabilityGroup::Map,
        min_protocol: 20,
        docs: "Get the value for a key from a map. Traps if key is not found.",
    },
    HostImportCapability {
        module: "m",
        name: "2",
        function: "map_del",
        capability_id: "map.map_del",
        group: CapabilityGroup::Map,
        min_protocol: 20,
        docs: "Remove a key/value mapping from a map if it exists, traps if doesn't.",
    },
    HostImportCapability {
        module: "m",
        name: "3",
        function: "map_len",
        capability_id: "map.map_len",
        group: CapabilityGroup::Map,
        min_protocol: 20,
        docs: "Get the size of a map.",
    },
    HostImportCapability {
        module: "m",
        name: "4",
        function: "map_has",
        capability_id: "map.map_has",
        group: CapabilityGroup::Map,
        min_protocol: 20,
        docs: "Test for the presence of a key in a map. Returns Bool.",
    },
    HostImportCapability {
        module: "m",
        name: "5",
        function: "map_key_by_pos",
        capability_id: "map.map_key_by_pos",
        group: CapabilityGroup::Map,
        min_protocol: 20,
        docs: "Get the key from a map at position `i`. If `i` is an invalid position, return ScError.",
    },
    HostImportCapability {
        module: "m",
        name: "6",
        function: "map_val_by_pos",
        capability_id: "map.map_val_by_pos",
        group: CapabilityGroup::Map,
        min_protocol: 20,
        docs: "Get the value from a map at position `i`. If `i` is an invalid position, return ScError.",
    },
    HostImportCapability {
        module: "m",
        name: "7",
        function: "map_keys",
        capability_id: "map.map_keys",
        group: CapabilityGroup::Map,
        min_protocol: 20,
        docs: "Return a new vector containing all the keys in a map. The new vector is ordered in the original map's key-sorted order.",
    },
    HostImportCapability {
        module: "m",
        name: "8",
        function: "map_values",
        capability_id: "map.map_values",
        group: CapabilityGroup::Map,
        min_protocol: 20,
        docs: "Return a new vector containing all the values in a map. The new vector is ordered in the original map's key-sorted order.",
    },
    HostImportCapability {
        module: "m",
        name: "9",
        function: "map_new_from_linear_memory",
        capability_id: "map.map_new_from_linear_memory",
        group: CapabilityGroup::Map,
        min_protocol: 20,
        docs: "Return a new map initialized from a pair of equal `len` length arrays, one for keys and one for values, specified by linear memory addresses. Key strings are specified as `len` 8 byte slices consisting of the 4 byte pointer and 4 byte length. Actual keys must be byte strings sorted in ascending order and be convertible to `Symbol` type. Values may be arbitrary `Val`s. Panics if any of the invariants above are violated.",
    },
    HostImportCapability {
        module: "m",
        name: "_",
        function: "map_new",
        capability_id: "map.map_new",
        group: CapabilityGroup::Map,
        min_protocol: 20,
        docs: "Create an empty new map.",
    },
    HostImportCapability {
        module: "m",
        name: "a",
        function: "map_unpack_to_linear_memory",
        capability_id: "map.map_unpack_to_linear_memory",
        group: CapabilityGroup::Map,
        min_protocol: 20,
        docs: "Copy all value `Val`s from `map` to the linear memory array at `vals_pos` address. `len` must match the number of entries in `map`. Map keys must be of `Symbol` type and must match the key byte strings in the linear memory array at `keys_pos` address. Key strings are specified as 8 byte slices consisting of the 4 byte pointer and 4 byte length. Keys must be sorted in ascending order. Panics if any of the invariants above are violated.",
    },
    HostImportCapability {
        module: "m",
        name: "b",
        function: "sparse_map_new_from_linear_memory",
        capability_id: "map.sparse_map_new_from_linear_memory",
        group: CapabilityGroup::Map,
        min_protocol: 28,
        docs: "Return a new map initialized from a pair of equal `len` length arrays, one for keys and one for values, specified by linear memory addresses. Key strings are specified as `len` 8 byte slices consisting of the 4 byte pointer and 4 byte length. Actual keys must be byte strings sorted in ascending order and be convertible to `Symbol` type. Values may be arbitrary `Val`s. Key-value pairs where the value is `Void` are not included into the final map. Panics if any of the invariants above are violated.",
    },
    HostImportCapability {
        module: "m",
        name: "c",
        function: "sparse_map_unpack_to_linear_memory",
        capability_id: "map.sparse_map_unpack_to_linear_memory",
        group: CapabilityGroup::Map,
        min_protocol: 28,
        docs: "Fetch value `Val`s from `map` to the linear memory array at `vals_pos` address according to the key byte strings stored in linear memory at `keys_pos`. Key strings are specified as 8 byte slices consisting of the 4 byte pointer and 4 byte length. Keys must be sorted in ascending order. The map keys are expected to have `Symbol` type and its content bytes are matched to the input keys. If there is no matching map key, the corresponding value is set to `Void`. Panics if any of the invariants above are violated.",
    },
    HostImportCapability {
        module: "v",
        name: "0",
        function: "vec_put",
        capability_id: "vec.vec_put",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Update the value at index `i` in the vector. Return the new vector. Trap if the index is out of bounds.",
    },
    HostImportCapability {
        module: "v",
        name: "1",
        function: "vec_get",
        capability_id: "vec.vec_get",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Returns the element at index `i` of the vector. Traps if the index is out of bound.",
    },
    HostImportCapability {
        module: "v",
        name: "2",
        function: "vec_del",
        capability_id: "vec.vec_del",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Delete an element in a vector at index `i`, shifting all elements after it to the left. Return the new vector. Traps if the index is out of bound.",
    },
    HostImportCapability {
        module: "v",
        name: "3",
        function: "vec_len",
        capability_id: "vec.vec_len",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Returns length of the vector.",
    },
    HostImportCapability {
        module: "v",
        name: "4",
        function: "vec_push_front",
        capability_id: "vec.vec_push_front",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Push a value to the front of a vector.",
    },
    HostImportCapability {
        module: "v",
        name: "5",
        function: "vec_pop_front",
        capability_id: "vec.vec_pop_front",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Removes the first element from the vector and returns the new vector. Traps if original vector is empty.",
    },
    HostImportCapability {
        module: "v",
        name: "6",
        function: "vec_push_back",
        capability_id: "vec.vec_push_back",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Appends an element to the back of the vector.",
    },
    HostImportCapability {
        module: "v",
        name: "7",
        function: "vec_pop_back",
        capability_id: "vec.vec_pop_back",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Removes the last element from the vector and returns the new vector. Traps if original vector is empty.",
    },
    HostImportCapability {
        module: "v",
        name: "8",
        function: "vec_front",
        capability_id: "vec.vec_front",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Return the first element in the vector. Traps if the vector is empty",
    },
    HostImportCapability {
        module: "v",
        name: "9",
        function: "vec_back",
        capability_id: "vec.vec_back",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Return the last element in the vector. Traps if the vector is empty",
    },
    HostImportCapability {
        module: "v",
        name: "_",
        function: "vec_new",
        capability_id: "vec.vec_new",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Creates an empty new vector.",
    },
    HostImportCapability {
        module: "v",
        name: "a",
        function: "vec_insert",
        capability_id: "vec.vec_insert",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Inserts an element at index `i` within the vector, shifting all elements after it to the right. Traps if the index is out of bound",
    },
    HostImportCapability {
        module: "v",
        name: "b",
        function: "vec_append",
        capability_id: "vec.vec_append",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Clone the vector `v1`, then moves all the elements of vector `v2` into it. Return the new vector. Traps if number of elements in the vector overflows a u32.",
    },
    HostImportCapability {
        module: "v",
        name: "c",
        function: "vec_slice",
        capability_id: "vec.vec_slice",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Copy the elements from `start` index until `end` index, exclusive, in the vector and create a new vector from it. Return the new vector. Traps if the index is out of bound.",
    },
    HostImportCapability {
        module: "v",
        name: "d",
        function: "vec_first_index_of",
        capability_id: "vec.vec_first_index_of",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Get the index of the first occurrence of a given element in the vector. Returns the u32 index of the value if it's there. Otherwise, it returns `Void`.",
    },
    HostImportCapability {
        module: "v",
        name: "e",
        function: "vec_last_index_of",
        capability_id: "vec.vec_last_index_of",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Get the index of the last occurrence of a given element in the vector. Returns the u32 index of the value if it's there. Otherwise, it returns `Void`.",
    },
    HostImportCapability {
        module: "v",
        name: "f",
        function: "vec_binary_search",
        capability_id: "vec.vec_binary_search",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Binary search a sorted vector for a given element. If it exists, the high 32 bits of the return value is 0x0000_0001 and the low 32 bits contain the u32 index of the element. If it does not exist, the high 32 bits of the return value is 0x0000_0000 and the low-32 bits contain the u32 index at which the element would need to be inserted into the vector to maintain sorted order.",
    },
    HostImportCapability {
        module: "v",
        name: "g",
        function: "vec_new_from_linear_memory",
        capability_id: "vec.vec_new_from_linear_memory",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Return a new vec initialized from an input slice of Vals given by a linear-memory address and length in Vals.",
    },
    HostImportCapability {
        module: "v",
        name: "h",
        function: "vec_unpack_to_linear_memory",
        capability_id: "vec.vec_unpack_to_linear_memory",
        group: CapabilityGroup::Vec,
        min_protocol: 20,
        docs: "Copy the Vals of a vec into an array at a given linear-memory address and length in Vals.",
    },
    HostImportCapability {
        module: "l",
        name: "0",
        function: "has_contract_data",
        capability_id: "ledger.has_contract_data",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "",
    },
    HostImportCapability {
        module: "l",
        name: "1",
        function: "get_contract_data",
        capability_id: "ledger.get_contract_data",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "",
    },
    HostImportCapability {
        module: "l",
        name: "2",
        function: "del_contract_data",
        capability_id: "ledger.del_contract_data",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "",
    },
    HostImportCapability {
        module: "l",
        name: "3",
        function: "create_contract",
        capability_id: "ledger.create_contract",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "Creates the contract instance on behalf of `deployer`. `deployer` must authorize this call via Soroban auth framework, i.e. this calls `deployer.require_auth` with respective arguments. `wasm_hash` must be a hash of the contract code that has already been uploaded on this network. `salt` is used to create a unique contract id. Returns the address of the created contract.",
    },
    HostImportCapability {
        module: "l",
        name: "4",
        function: "create_asset_contract",
        capability_id: "ledger.create_asset_contract",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "Creates the instance of Stellar Asset contract corresponding to the provided asset. `serialized_asset` is `stellar::Asset` XDR serialized to bytes format. Returns the address of the created contract.",
    },
    HostImportCapability {
        module: "l",
        name: "5",
        function: "upload_wasm",
        capability_id: "ledger.upload_wasm",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "Uploads provided `wasm` bytecode to the network and returns its identifier (SHA-256 hash). No-op in case if the same Wasm object already exists.",
    },
    HostImportCapability {
        module: "l",
        name: "6",
        function: "update_current_contract_wasm",
        capability_id: "ledger.update_current_contract_wasm",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "Replaces the executable of the current contract with the provided Wasm code identified by a hash. Wasm entry corresponding to the hash has to already be present in the ledger. The update happens only after the current contract invocation has successfully finished, so this can be safely called in the middle of a function.",
    },
    HostImportCapability {
        module: "l",
        name: "7",
        function: "extend_contract_data_ttl",
        capability_id: "ledger.extend_contract_data_ttl",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "If the entry's TTL is below `threshold` ledgers, extend `live_until_ledger_seq` such that TTL == `extend_to`, where TTL is defined as live_until_ledger_seq - current ledger. If attempting to extend the entry past the maximum allowed value (defined as the current ledger + `max_entry_ttl` - 1), and the entry is `Persistent`, its new `live_until_ledger_seq` will be clamped to the max; if the entry is `Temporary`, the function traps.",
    },
    HostImportCapability {
        module: "l",
        name: "8",
        function: "extend_current_contract_instance_and_code_ttl",
        capability_id: "ledger.extend_current_contract_instance_and_code_ttl",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "If the TTL for the current contract instance and code (if applicable) is below `threshold` ledgers, extend `live_until_ledger_seq` such that TTL == `extend_to`, where TTL is defined as live_until_ledger_seq - current ledger. If attempting to extend past the maximum allowed value (defined as the current ledger + `max_entry_ttl` - 1), the new `live_until_ledger_seq` will be clamped to the max.",
    },
    HostImportCapability {
        module: "l",
        name: "9",
        function: "extend_contract_instance_and_code_ttl",
        capability_id: "ledger.extend_contract_instance_and_code_ttl",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "If the TTL for the provided contract instance and code (if applicable) is below `threshold` ledgers, extend `live_until_ledger_seq` such that TTL == `extend_to`, where TTL is defined as live_until_ledger_seq - current ledger. If attempting to extend past the maximum allowed value (defined as the current ledger + `max_entry_ttl` - 1), the new `live_until_ledger_seq` will be clamped to the max.",
    },
    HostImportCapability {
        module: "l",
        name: "_",
        function: "put_contract_data",
        capability_id: "ledger.put_contract_data",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "",
    },
    HostImportCapability {
        module: "l",
        name: "a",
        function: "get_contract_id",
        capability_id: "ledger.get_contract_id",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "Get the id of a contract without creating it. `deployer` is address of the contract deployer. `salt` is used to create a unique contract id. Returns the address of the would-be contract.",
    },
    HostImportCapability {
        module: "l",
        name: "b",
        function: "get_asset_contract_id",
        capability_id: "ledger.get_asset_contract_id",
        group: CapabilityGroup::Ledger,
        min_protocol: 20,
        docs: "Get the id of the Stellar Asset contract corresponding to the provided asset without creating the instance. `serialized_asset` is `stellar::Asset` XDR serialized to bytes format. Returns the address of the would-be asset contract.",
    },
    HostImportCapability {
        module: "l",
        name: "c",
        function: "extend_contract_instance_ttl",
        capability_id: "ledger.extend_contract_instance_ttl",
        group: CapabilityGroup::Ledger,
        min_protocol: 21,
        docs: "If the TTL for the provided contract instance is below `threshold` ledgers, extend `live_until_ledger_seq` such that TTL == `extend_to`, where TTL is defined as live_until_ledger_seq - current ledger. If attempting to extend past the maximum allowed value (defined as the current ledger + `max_entry_ttl` - 1), the new `live_until_ledger_seq` will be clamped to the max.",
    },
    HostImportCapability {
        module: "l",
        name: "d",
        function: "extend_contract_code_ttl",
        capability_id: "ledger.extend_contract_code_ttl",
        group: CapabilityGroup::Ledger,
        min_protocol: 21,
        docs: "If the TTL for the provided contract's code (if applicable) is below `threshold` ledgers, extend `live_until_ledger_seq` such that TTL == `extend_to`, where TTL is defined as live_until_ledger_seq - current ledger. If attempting to extend past the maximum allowed value (defined as the current ledger + `max_entry_ttl` - 1), the new `live_until_ledger_seq` will be clamped to the max.",
    },
    HostImportCapability {
        module: "l",
        name: "e",
        function: "create_contract_with_constructor",
        capability_id: "ledger.create_contract_with_constructor",
        group: CapabilityGroup::Ledger,
        min_protocol: 22,
        docs: "Creates the contract instance on behalf of `deployer`. Created contract must be created from a Wasm that has a constructor. `deployer` must authorize this call via Soroban auth framework, i.e. this calls `deployer.require_auth` with respective arguments. `wasm_hash` must be a hash of the contract code that has already been uploaded on this network. `salt` is used to create a unique contract id. `constructor_args` are forwarded into created contract's constructor (`__constructor`) function. Returns the address of the created contract.",
    },
    HostImportCapability {
        module: "l",
        name: "f",
        function: "extend_contract_data_ttl_v2",
        capability_id: "ledger.extend_contract_data_ttl_v2",
        group: CapabilityGroup::Ledger,
        min_protocol: 26,
        docs: "Extend the contract data entry's TTL to be up to `extend_to` ledgers, where TTL is defined as `entry_live_until_ledger_seq - current_ledger_seq`. The TTL extension only actually happens if it is at least `min_extension`, otherwise this function is a no-op. The amount of extension ledgers will not exceed `max_extension` ledgers. If attempting to extend the entry past the maximum allowed value (defined as the current ledger + `max_entry_ttl` - 1), and the entry is `Persistent`, its new `live_until_ledger_seq` will be clamped to the max; if the entry is `Temporary`, the function traps.",
    },
    HostImportCapability {
        module: "l",
        name: "g",
        function: "extend_contract_instance_and_code_ttl_v2",
        capability_id: "ledger.extend_contract_instance_and_code_ttl_v2",
        group: CapabilityGroup::Ledger,
        min_protocol: 26,
        docs: "Extend the contract instance and/or corresponding code entry TTL to be up to `extend_to` ledgers, where TTL is defined as `entry_live_until_ledger_seq - current_ledger_seq`. `extension_scope` defines whether contract instance, code, or both will be extended. The TTL extension only actually happens if it is at least `min_extension`, otherwise this function is a no-op. The amount of extension ledgers will not exceed `max_extension` ledgers. If attempting to extend an entry past the maximum allowed value (defined as the current ledger + `max_entry_ttl` - 1), its new `live_until_ledger_seq` will be clamped to the max.",
    },
    HostImportCapability {
        module: "l",
        name: "h",
        function: "create_executable_tag",
        capability_id: "ledger.create_executable_tag",
        group: CapabilityGroup::Ledger,
        min_protocol: 28,
        docs: "Creates a new `ExecutableTag` object holding the contents of the provided string. The tag acts as a key identifying an executable reference contract data entry. Executable reference entries may be used by other contracts to fetch their executable.",
    },
    HostImportCapability {
        module: "l",
        name: "i",
        function: "create_external_ref_contract",
        capability_id: "ledger.create_external_ref_contract",
        group: CapabilityGroup::Ledger,
        min_protocol: 28,
        docs: "Creates the contract instance on behalf of `deployer`. `deployer` must authorize this call via Soroban auth framework, i.e. this calls `deployer.require_auth` with respective arguments. Executable is read from the `executable_owner` contract storage entry keyed by `tag`. Currently the only supported external executable kind is hash of an existing Wasm. `salt` is used to create a unique contract id. `constructor_args` are forwarded into created contract's constructor (`__constructor`) function. Returns the address of the created contract.",
    },
    HostImportCapability {
        module: "l",
        name: "j",
        function: "update_current_contract_executable_ref",
        capability_id: "ledger.update_current_contract_executable_ref",
        group: CapabilityGroup::Ledger,
        min_protocol: 28,
        docs: "Replaces the executable of the current contract with the provided executable reference. Executable is read from the `executable_owner` contract storage entry keyed by `tag`. Currently the only supported external executable kind is hash of an existing Wasm. The update happens only after the current contract invocation has successfully finished, so this can be safely called in the middle of a function.",
    },
    HostImportCapability {
        module: "d",
        name: "0",
        function: "try_call",
        capability_id: "call.try_call",
        group: CapabilityGroup::Call,
        min_protocol: 20,
        docs: "Calls a function in another contract with arguments contained in vector `args`, returning either the result of the called function or an `Error` if the called function failed. The returned error is either a custom `ContractError` that the called contract returns explicitly, or an error with type `Context` and code `InvalidAction` in case of any other error in the called contract (such as a host function failure that caused a trap). `try_call` might trap in a few scenarios where the error can't be meaningfully recovered from, such as running out of budget.",
    },
    HostImportCapability {
        module: "d",
        name: "_",
        function: "call",
        capability_id: "call.call",
        group: CapabilityGroup::Call,
        min_protocol: 20,
        docs: "Calls a function in another contract with arguments contained in vector `args`. If the call is successful, returns the result of the called function. Traps otherwise.",
    },
    HostImportCapability {
        module: "b",
        name: "0",
        function: "deserialize_from_bytes",
        capability_id: "buf.deserialize_from_bytes",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Deserialize a `Bytes` object to get back the (SC)Val.",
    },
    HostImportCapability {
        module: "b",
        name: "1",
        function: "bytes_copy_to_linear_memory",
        capability_id: "buf.bytes_copy_to_linear_memory",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Copies a slice of bytes from a `Bytes` object specified at offset `b_pos` with length `len` into the linear memory at position `lm_pos`. Traps if either the `Bytes` object or the linear memory doesn't have enough bytes.",
    },
    HostImportCapability {
        module: "b",
        name: "2",
        function: "bytes_copy_from_linear_memory",
        capability_id: "buf.bytes_copy_from_linear_memory",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Copies a segment of the linear memory specified at position `lm_pos` with length `len`, into a `Bytes` object at offset `b_pos`. The `Bytes` object may grow in size to accommodate the new bytes. Traps if the linear memory doesn't have enough bytes.",
    },
    HostImportCapability {
        module: "b",
        name: "3",
        function: "bytes_new_from_linear_memory",
        capability_id: "buf.bytes_new_from_linear_memory",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Constructs a new `Bytes` object initialized with bytes copied from a linear memory slice specified at position `lm_pos` with length `len`.",
    },
    HostImportCapability {
        module: "b",
        name: "4",
        function: "bytes_new",
        capability_id: "buf.bytes_new",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Create an empty new `Bytes` object.",
    },
    HostImportCapability {
        module: "b",
        name: "5",
        function: "bytes_put",
        capability_id: "buf.bytes_put",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Update the value at index `i` in the `Bytes` object. Return the new `Bytes`. Trap if the index is out of bounds.",
    },
    HostImportCapability {
        module: "b",
        name: "6",
        function: "bytes_get",
        capability_id: "buf.bytes_get",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Returns the element at index `i` of the `Bytes` object. Traps if the index is out of bound.",
    },
    HostImportCapability {
        module: "b",
        name: "7",
        function: "bytes_del",
        capability_id: "buf.bytes_del",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Delete an element in a `Bytes` object at index `i`, shifting all elements after it to the left. Return the new `Bytes`. Traps if the index is out of bound.",
    },
    HostImportCapability {
        module: "b",
        name: "8",
        function: "bytes_len",
        capability_id: "buf.bytes_len",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Returns length of the `Bytes` object.",
    },
    HostImportCapability {
        module: "b",
        name: "9",
        function: "bytes_push",
        capability_id: "buf.bytes_push",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Appends an element to the back of the `Bytes` object.",
    },
    HostImportCapability {
        module: "b",
        name: "_",
        function: "serialize_to_bytes",
        capability_id: "buf.serialize_to_bytes",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Serializes an (SC)Val into XDR opaque `Bytes` object.",
    },
    HostImportCapability {
        module: "b",
        name: "a",
        function: "bytes_pop",
        capability_id: "buf.bytes_pop",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Removes the last element from the `Bytes` object and returns the new `Bytes`. Traps if original `Bytes` is empty.",
    },
    HostImportCapability {
        module: "b",
        name: "b",
        function: "bytes_front",
        capability_id: "buf.bytes_front",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Return the first element in the `Bytes` object. Traps if the `Bytes` is empty",
    },
    HostImportCapability {
        module: "b",
        name: "c",
        function: "bytes_back",
        capability_id: "buf.bytes_back",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Return the last element in the `Bytes` object. Traps if the `Bytes` is empty",
    },
    HostImportCapability {
        module: "b",
        name: "d",
        function: "bytes_insert",
        capability_id: "buf.bytes_insert",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Inserts an element at index `i` within the `Bytes` object, shifting all elements after it to the right. Traps if the index is out of bound",
    },
    HostImportCapability {
        module: "b",
        name: "e",
        function: "bytes_append",
        capability_id: "buf.bytes_append",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Clone the `Bytes` object `b1`, then moves all the elements of `Bytes` object `b2` into it. Return the new `Bytes`. Traps if its length overflows a u32.",
    },
    HostImportCapability {
        module: "b",
        name: "f",
        function: "bytes_slice",
        capability_id: "buf.bytes_slice",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Copies the elements from `start` index until `end` index, exclusive, in the `Bytes` object and creates a new `Bytes` from it. Returns the new `Bytes`. Traps if the index is out of bound.",
    },
    HostImportCapability {
        module: "b",
        name: "g",
        function: "string_copy_to_linear_memory",
        capability_id: "buf.string_copy_to_linear_memory",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Copies a slice of bytes from a `String` object specified at offset `s_pos` with length `len` into the linear memory at position `lm_pos`. Traps if either the `String` object or the linear memory doesn't have enough bytes.",
    },
    HostImportCapability {
        module: "b",
        name: "h",
        function: "symbol_copy_to_linear_memory",
        capability_id: "buf.symbol_copy_to_linear_memory",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Copies a slice of bytes from a `Symbol` object specified at offset `s_pos` with length `len` into the linear memory at position `lm_pos`. Traps if either the `String` object or the linear memory doesn't have enough bytes.",
    },
    HostImportCapability {
        module: "b",
        name: "i",
        function: "string_new_from_linear_memory",
        capability_id: "buf.string_new_from_linear_memory",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Constructs a new `String` object initialized with bytes copied from a linear memory slice specified at position `lm_pos` with length `len`.",
    },
    HostImportCapability {
        module: "b",
        name: "j",
        function: "symbol_new_from_linear_memory",
        capability_id: "buf.symbol_new_from_linear_memory",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Constructs a new `Symbol` object initialized with bytes copied from a linear memory slice specified at position `lm_pos` with length `len`.",
    },
    HostImportCapability {
        module: "b",
        name: "k",
        function: "string_len",
        capability_id: "buf.string_len",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Returns length of the `String` object.",
    },
    HostImportCapability {
        module: "b",
        name: "l",
        function: "symbol_len",
        capability_id: "buf.symbol_len",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Returns length of the `Symbol` object.",
    },
    HostImportCapability {
        module: "b",
        name: "m",
        function: "symbol_index_in_linear_memory",
        capability_id: "buf.symbol_index_in_linear_memory",
        group: CapabilityGroup::Buf,
        min_protocol: 20,
        docs: "Return the index of a Symbol in an array of linear-memory byte-slices, or trap if not found.",
    },
    HostImportCapability {
        module: "b",
        name: "n",
        function: "string_to_bytes",
        capability_id: "buf.string_to_bytes",
        group: CapabilityGroup::Buf,
        min_protocol: 23,
        docs: "Converts the provided string to bytes with exactly the same contents.",
    },
    HostImportCapability {
        module: "b",
        name: "o",
        function: "bytes_to_string",
        capability_id: "buf.bytes_to_string",
        group: CapabilityGroup::Buf,
        min_protocol: 23,
        docs: "Converts the provided bytes array to string with exactly the same contents. No encoding checks are performed and thus the output string's encoding should be interpreted by the consumer of the string.",
    },
    HostImportCapability {
        module: "c",
        name: "0",
        function: "verify_sig_ed25519",
        capability_id: "crypto.verify_sig_ed25519",
        group: CapabilityGroup::Crypto,
        min_protocol: 20,
        docs: "",
    },
    HostImportCapability {
        module: "c",
        name: "1",
        function: "compute_hash_keccak256",
        capability_id: "crypto.compute_hash_keccak256",
        group: CapabilityGroup::Crypto,
        min_protocol: 20,
        docs: "Returns the keccak256 hash of given input bytes.",
    },
    HostImportCapability {
        module: "c",
        name: "2",
        function: "recover_key_ecdsa_secp256k1",
        capability_id: "crypto.recover_key_ecdsa_secp256k1",
        group: CapabilityGroup::Crypto,
        min_protocol: 20,
        docs: "Recovers the SEC-1-encoded ECDSA secp256k1 public key that produced a given 64-byte `signature` over a given 32-byte `msg_digest` for a given `recovery_id` byte. Warning: The `msg_digest` must be produced by a secure cryptographic hash function on the message, otherwise the attacker can potentially forge signatures. The `signature` is the ECDSA signature `(r, s)` serialized as fixed-size big endian scalar values, both `r`, `s` must be non-zero and `s` must be in the lower range. Returns a `BytesObject` containing 65-bytes representing SEC-1 encoded point in uncompressed format. The `recovery_id` is an integer value `0`, `1`, `2`, or `3`, the low bit (0/1) indicates the parity of the y-coordinate of the `public_key` (even/odd) and the high bit (3/4) indicate if the `r` (x-coordinate of `k x G`) has overflown during its computation.",
    },
    HostImportCapability {
        module: "c",
        name: "3",
        function: "verify_sig_ecdsa_secp256r1",
        capability_id: "crypto.verify_sig_ecdsa_secp256r1",
        group: CapabilityGroup::Crypto,
        min_protocol: 21,
        docs: "Verifies the `signature` using an ECDSA secp256r1 `public_key` on a 32-byte `msg_digest`. Warning: The `msg_digest` must be produced by a secure cryptographic hash function on the message, otherwise the attacker can potentially forge signatures. The `public_key` is expected to be 65 bytes in length, representing a SEC-1 encoded point in uncompressed format. The `signature` is the ECDSA signature `(r, s)` serialized as fixed-size big endian scalar values, both `r`, `s` must be non-zero and `s` must be in the lower range.",
    },
    HostImportCapability {
        module: "c",
        name: "4",
        function: "bls12_381_check_g1_is_in_subgroup",
        capability_id: "crypto.bls12_381_check_g1_is_in_subgroup",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "Checks if the input G1 point is in the correct subgroup. This function will error if `point` is not on the curve",
    },
    HostImportCapability {
        module: "c",
        name: "5",
        function: "bls12_381_g1_add",
        capability_id: "crypto.bls12_381_g1_add",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "Adds two BLS12-381 G1 points given in bytes format and returns the resulting G1 point in bytes format. G1 serialization format: `concat(be_bytes(X), be_bytes(Y))` and the most significant three bits of X encodes flags, i.e. bits(X) = [compression_flag, infinity_flag, sort_flag, bit_3, .. bit_383]. This function does NOT perform subgroup check on the inputs.",
    },
    HostImportCapability {
        module: "c",
        name: "6",
        function: "bls12_381_g1_mul",
        capability_id: "crypto.bls12_381_g1_mul",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "Multiplies a BLS12-381 G1 point by a scalar (Fr), and returns the resulting G1 point in bytes format.",
    },
    HostImportCapability {
        module: "c",
        name: "7",
        function: "bls12_381_g1_msm",
        capability_id: "crypto.bls12_381_g1_msm",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "Performs multi-scalar-multiplication (inner product) on a vector of BLS12-381 G1 points (`Vec<BytesObject>`) by a vector of scalars (`Vec<U256Val>`), and returns the resulting G1 point in bytes format.",
    },
    HostImportCapability {
        module: "c",
        name: "8",
        function: "bls12_381_map_fp_to_g1",
        capability_id: "crypto.bls12_381_map_fp_to_g1",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "Maps a BLS12-381 field element (Fp) to G1 point. The input is a BytesObject containing Fp serialized in big-endian order",
    },
    HostImportCapability {
        module: "c",
        name: "9",
        function: "bls12_381_hash_to_g1",
        capability_id: "crypto.bls12_381_hash_to_g1",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "Hashes a message to a BLS12-381 G1 point, with implementation following the specification in [Hashing to Elliptic Curves](https://datatracker.ietf.org/doc/html/rfc9380) (ciphersuite 'BLS12381G1_XMD:SHA-256_SSWU_RO_'). `dst` is the domain separation tag that will be concatenated with the `msg` during hashing, it is intended to keep hashing inputs of different applications separate. It is required `0 < len(dst_bytes) < 256`. DST **must** be chosen with care to avoid compromising the application's security properties. Refer to section 3.1 in the RFC on requirements of DST.",
    },
    HostImportCapability {
        module: "c",
        name: "_",
        function: "compute_hash_sha256",
        capability_id: "crypto.compute_hash_sha256",
        group: CapabilityGroup::Crypto,
        min_protocol: 20,
        docs: "",
    },
    HostImportCapability {
        module: "c",
        name: "a",
        function: "bls12_381_check_g2_is_in_subgroup",
        capability_id: "crypto.bls12_381_check_g2_is_in_subgroup",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "Checks if the input G2 point is in the correct subgroup. This function will error if `point` is not on the curve",
    },
    HostImportCapability {
        module: "c",
        name: "b",
        function: "bls12_381_g2_add",
        capability_id: "crypto.bls12_381_g2_add",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "Adds two BLS12-381 G2 points given in bytes format and returns the resulting G2 point in bytes format. G2 serialization format: concat(be_bytes(X_c1), be_bytes(X_c0), be_bytes(Y_c1), be_bytes(Y_c0)), and the most significant three bits of X_c1 are flags i.e. bits(X_c1) = [compression_flag, infinity_flag, sort_flag, bit_3, .. bit_383]. This function does NOT perform subgroup check on the inputs.",
    },
    HostImportCapability {
        module: "c",
        name: "c",
        function: "bls12_381_g2_mul",
        capability_id: "crypto.bls12_381_g2_mul",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "Multiplies a BLS12-381 G2 point by a scalar (Fr), and returns the resulting G2 point in bytes format.",
    },
    HostImportCapability {
        module: "c",
        name: "d",
        function: "bls12_381_g2_msm",
        capability_id: "crypto.bls12_381_g2_msm",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "Performs multi-scalar-multiplication (inner product) on a vector of BLS12-381 G2 points (`Vec<BytesObject>`) by a vector of scalars (`Vec<U256Val>`) , and returns the resulting G2 point in bytes format.",
    },
    HostImportCapability {
        module: "c",
        name: "e",
        function: "bls12_381_map_fp2_to_g2",
        capability_id: "crypto.bls12_381_map_fp2_to_g2",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "Maps a BLS12-381 quadratic extension field element (Fp2) to G2 point. Fp2 serialization format: concat(be_bytes(c1), be_bytes(c0))",
    },
    HostImportCapability {
        module: "c",
        name: "f",
        function: "bls12_381_hash_to_g2",
        capability_id: "crypto.bls12_381_hash_to_g2",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "Hashes a message to a BLS12-381 G2 point, with implementation following the specification in [Hashing to Elliptic Curves](https://datatracker.ietf.org/doc/html/rfc9380) (ciphersuite 'BLS12381G2_XMD:SHA-256_SSWU_RO_'). `dst` is the domain separation tag that will be concatenated with the `msg` during hashing, it is intended to keep hashing inputs of different applications separate. It is required `0 < len(dst_bytes) < 256`. DST **must** be chosen with care to avoid compromising the application's security properties. Refer to section 3.1 in the RFC on requirements of DST.",
    },
    HostImportCapability {
        module: "c",
        name: "g",
        function: "bls12_381_multi_pairing_check",
        capability_id: "crypto.bls12_381_multi_pairing_check",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "performs pairing operation on a vector of `G1` (`Vec<BytesObject>`) and a vector of `G2` points (`Vec<BytesObject>`) , return true if the result equals `1_fp12`",
    },
    HostImportCapability {
        module: "c",
        name: "h",
        function: "bls12_381_fr_add",
        capability_id: "crypto.bls12_381_fr_add",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "performs addition `(lhs + rhs) mod r` between two BLS12-381 scalar elements (Fr), where r is the subgroup order",
    },
    HostImportCapability {
        module: "c",
        name: "i",
        function: "bls12_381_fr_sub",
        capability_id: "crypto.bls12_381_fr_sub",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "performs subtraction `(lhs - rhs) mod r` between two BLS12-381 scalar elements (Fr), where r is the subgroup order",
    },
    HostImportCapability {
        module: "c",
        name: "j",
        function: "bls12_381_fr_mul",
        capability_id: "crypto.bls12_381_fr_mul",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "performs multiplication `(lhs * rhs) mod r` between two BLS12-381 scalar elements (Fr), where r is the subgroup order",
    },
    HostImportCapability {
        module: "c",
        name: "k",
        function: "bls12_381_fr_pow",
        capability_id: "crypto.bls12_381_fr_pow",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "performs exponentiation of a BLS12-381 scalar element (Fr) with a u64 exponent i.e. `lhs.exp(rhs) mod r`, where r is the subgroup order",
    },
    HostImportCapability {
        module: "c",
        name: "l",
        function: "bls12_381_fr_inv",
        capability_id: "crypto.bls12_381_fr_inv",
        group: CapabilityGroup::Crypto,
        min_protocol: 22,
        docs: "performs inversion of a BLS12-381 scalar element (Fr) modulo r (the subgroup order)",
    },
    HostImportCapability {
        module: "c",
        name: "m",
        function: "bn254_g1_add",
        capability_id: "crypto.bn254_g1_add",
        group: CapabilityGroup::Crypto,
        min_protocol: 25,
        docs: "Adds two BN254 G1 points. G1 encoding: 64-byte uncompressed format: be_bytes(X)||be_bytes(Y), where X and Y are 32-byte big-endian Fp field elements. The two flag bits (0x80 and 0x40) of the first byte must be unset -- infinity is represented as 64 zero bytes. Points must be on curve with no subgroup check needed (always in subgroup)",
    },
    HostImportCapability {
        module: "c",
        name: "n",
        function: "bn254_g1_mul",
        capability_id: "crypto.bn254_g1_mul",
        group: CapabilityGroup::Crypto,
        min_protocol: 25,
        docs: "Multiplies a BN254 G1 point by a scalar from the scalar field Fr. The point uses the same 64-byte encoding as bn254_g1_add. The scalar is a U256Val representing a 256-bit integer that is reduced modulo the Fr field order.",
    },
    HostImportCapability {
        module: "c",
        name: "o",
        function: "bn254_multi_pairing_check",
        capability_id: "crypto.bn254_multi_pairing_check",
        group: CapabilityGroup::Crypto,
        min_protocol: 25,
        docs: "Performs BN254 multi-pairing check over equal-length non-empty vectors of G1 and G2 points. Returns true iff the product of pairings e(G1[0],G2[0])*...*e(G1[n-1],G2[n-1]) equals 1 in Fq12. G1 encoding: 64 bytes as in bn254_g1_add. G2 encoding: 128-byte uncompressed format: be_bytes(X)||be_bytes(Y), where X and Y are Fp2 elements (64 bytes each). Fp2 element encoding: be_bytes(c1)||be_bytes(c0) where c0 is the real part and c1 is the imaginary part (each 32-byte big-endian Fp). The two flag bits (0x80 and 0x40) of the first byte must be unset -- G2 infinity is 128 zero bytes. G2 points must be on curve AND in the correct subgroup.",
    },
    HostImportCapability {
        module: "c",
        name: "p",
        function: "poseidon_permutation",
        capability_id: "crypto.poseidon_permutation",
        group: CapabilityGroup::Crypto,
        min_protocol: 25,
        docs: "Performs Poseidon permutation on input vector. input: vector of field elements (length t). field: 'BLS12_381' or 'BN254'. t: state size. d: S-box degree (5 for BLS12_381/BN254). rounds_f: number of full rounds (must be even). rounds_p: number of partial rounds. mds: t-by-t MDS matrix as Vec<Vec<Scalar>>. round_constants: (rounds_f+rounds_p)-by-t round constants matrix as Vec<Vec<Scalar>>. Returns output vector after permutation.",
    },
    HostImportCapability {
        module: "c",
        name: "q",
        function: "poseidon2_permutation",
        capability_id: "crypto.poseidon2_permutation",
        group: CapabilityGroup::Crypto,
        min_protocol: 25,
        docs: "Performs Poseidon2 permutation on input vector. input: vector of field elements (length t). field: 'BLS12_381' or 'BN254'. t: state size. d: S-box degree (5 for BLS12_381/BN254). rounds_f: number of full rounds (must be even). rounds_p: number of partial rounds. mat_internal_diag_m_1: internal matrix diagonal minus 1 as Vec<Scalar> (length t). round_constants: (rounds_f+rounds_p)-by-t round constants matrix as Vec<Vec<Scalar>>. Returns output vector after permutation.",
    },
    HostImportCapability {
        module: "c",
        name: "r",
        function: "bn254_g1_msm",
        capability_id: "crypto.bn254_g1_msm",
        group: CapabilityGroup::Crypto,
        min_protocol: 26,
        docs: "Performs multi-scalar-multiplication (inner product) on a vector of BN254 G1 points (`Vec<BytesObject>`) by a vector of scalars (`Vec<U256Val>`), and returns the resulting G1 point in 64-byte uncompressed format.",
    },
    HostImportCapability {
        module: "c",
        name: "s",
        function: "bn254_fr_add",
        capability_id: "crypto.bn254_fr_add",
        group: CapabilityGroup::Crypto,
        min_protocol: 26,
        docs: "Performs addition `(lhs + rhs) mod r` between two BN254 scalar elements (Fr), where r is the subgroup order",
    },
    HostImportCapability {
        module: "c",
        name: "t",
        function: "bn254_fr_sub",
        capability_id: "crypto.bn254_fr_sub",
        group: CapabilityGroup::Crypto,
        min_protocol: 26,
        docs: "Performs subtraction `(lhs - rhs) mod r` between two BN254 scalar elements (Fr), where r is the subgroup order",
    },
    HostImportCapability {
        module: "c",
        name: "u",
        function: "bn254_fr_mul",
        capability_id: "crypto.bn254_fr_mul",
        group: CapabilityGroup::Crypto,
        min_protocol: 26,
        docs: "Performs multiplication `(lhs * rhs) mod r` between two BN254 scalar elements (Fr), where r is the subgroup order",
    },
    HostImportCapability {
        module: "c",
        name: "v",
        function: "bn254_fr_pow",
        capability_id: "crypto.bn254_fr_pow",
        group: CapabilityGroup::Crypto,
        min_protocol: 26,
        docs: "Performs exponentiation of a BN254 scalar element (Fr) with a u64 exponent i.e. `lhs.exp(rhs) mod r`, where r is the subgroup order",
    },
    HostImportCapability {
        module: "c",
        name: "w",
        function: "bn254_fr_inv",
        capability_id: "crypto.bn254_fr_inv",
        group: CapabilityGroup::Crypto,
        min_protocol: 26,
        docs: "Performs inversion of a BN254 scalar element (Fr) modulo r (the subgroup order)",
    },
    HostImportCapability {
        module: "c",
        name: "x",
        function: "bls12_381_g1_is_on_curve",
        capability_id: "crypto.bls12_381_g1_is_on_curve",
        group: CapabilityGroup::Crypto,
        min_protocol: 26,
        docs: "Checks if a BLS12-381 G1 point is on the curve (does not check subgroup membership). Returns true if the point is on the curve, false otherwise.",
    },
    HostImportCapability {
        module: "c",
        name: "y",
        function: "bls12_381_g2_is_on_curve",
        capability_id: "crypto.bls12_381_g2_is_on_curve",
        group: CapabilityGroup::Crypto,
        min_protocol: 26,
        docs: "Checks if a BLS12-381 G2 point is on the curve (does not check subgroup membership). Returns true if the point is on the curve, false otherwise.",
    },
    HostImportCapability {
        module: "c",
        name: "z",
        function: "bn254_g1_is_on_curve",
        capability_id: "crypto.bn254_g1_is_on_curve",
        group: CapabilityGroup::Crypto,
        min_protocol: 26,
        docs: "Checks if a BN254 G1 point is on the curve. Returns true if the point is on the curve, false otherwise.",
    },
    HostImportCapability {
        module: "a",
        name: "0",
        function: "require_auth",
        capability_id: "address.require_auth",
        group: CapabilityGroup::Address,
        min_protocol: 20,
        docs: "Checks if the address has authorized the invocation of the current contract function with all the arguments of the invocation. Traps if the invocation hasn't been authorized.",
    },
    HostImportCapability {
        module: "a",
        name: "1",
        function: "strkey_to_address",
        capability_id: "address.strkey_to_address",
        group: CapabilityGroup::Address,
        min_protocol: 20,
        docs: "Converts a provided Stellar strkey address of an account or a contract ('G...' or 'C...' respectively) to an address object. `strkey` can be either `BytesObject` or `StringObject` (the contents should represent the `G.../C...` string in both cases). Any other valid or invalid strkey (e.g. 'S...') will trigger an error. Prefer directly using the Address objects whenever possible. This is only useful in the context of custom messaging protocols (e.g. cross-chain).",
    },
    HostImportCapability {
        module: "a",
        name: "2",
        function: "address_to_strkey",
        capability_id: "address.address_to_strkey",
        group: CapabilityGroup::Address,
        min_protocol: 20,
        docs: "Converts a provided address to Stellar strkey format ('G...' for account or 'C...' for contract). Prefer directly using the Address objects whenever possible. This is only useful in the context of custom messaging protocols (e.g. cross-chain).",
    },
    HostImportCapability {
        module: "a",
        name: "3",
        function: "authorize_as_curr_contract",
        capability_id: "address.authorize_as_curr_contract",
        group: CapabilityGroup::Address,
        min_protocol: 20,
        docs: "Authorizes sub-contract calls for the next contract call on behalf of the current contract. Every entry in the argument vector corresponds to `InvokerContractAuthEntry` contract type that authorizes a tree of `require_auth` calls on behalf of the current contract. The entries must not contain any authorizations for the direct contract call, i.e. if current contract needs to call contract function F1 that calls function F2 both of which require auth, only F2 should be present in `auth_entries`.",
    },
    HostImportCapability {
        module: "a",
        name: "4",
        function: "get_address_from_muxed_address",
        capability_id: "address.get_address_from_muxed_address",
        group: CapabilityGroup::Address,
        min_protocol: 23,
        docs: "Returns the address corresponding to the provided MuxedAddressObject as a new AddressObject. Note, that MuxedAddressObject consists of the address and multiplexing id, so this conversion just strips the multiplexing id from the input muxed address.",
    },
    HostImportCapability {
        module: "a",
        name: "5",
        function: "get_id_from_muxed_address",
        capability_id: "address.get_id_from_muxed_address",
        group: CapabilityGroup::Address,
        min_protocol: 23,
        docs: "Returns the multiplexing id corresponding to the provided MuxedAddressObject as a U64Val.",
    },
    HostImportCapability {
        module: "a",
        name: "6",
        function: "get_address_executable",
        capability_id: "address.get_address_executable",
        group: CapabilityGroup::Address,
        min_protocol: 23,
        docs: "Returns the executable corresponding to the provided address. When the address does not exist on-chain, returns `Void` value. When it does exist, returns a value of `AddressExecutable` contract type. It is an enum with `Wasm` value and the corresponding Wasm hash for the Wasm contracts, `StellarAsset` value for Stellar Asset contract instances, and `Account` value for the 'classic' (G-) accounts.",
    },
    HostImportCapability {
        module: "a",
        name: "7",
        function: "strkey_to_muxed_address",
        capability_id: "address.strkey_to_muxed_address",
        group: CapabilityGroup::Address,
        min_protocol: 26,
        docs: "Converts a provided Stellar strkey address of an account, muxed account, or a contract ('G...', 'M...' or 'C...' key respectively) to an AddressObject or MuxedAddressObject (for 'M...' keys). `strkey` can be either `BytesObject` or `StringObject` (the contents should represent the base32 strkey in both cases). Any other valid or invalid strkey (e.g. 'S...') will trigger an error. Prefer directly using the Address objects whenever possible. This is only useful in the context of custom messaging protocols (e.g. cross-chain).",
    },
    HostImportCapability {
        module: "a",
        name: "8",
        function: "muxed_address_to_strkey",
        capability_id: "address.muxed_address_to_strkey",
        group: CapabilityGroup::Address,
        min_protocol: 26,
        docs: "Converts a provided AddressObject or MuxedAddressObject to Stellar strkey format ('G...' for account, 'M...' for muxed account, or 'C...' for contract). Prefer directly using the Address objects whenever possible. This is only useful in the context of custom messaging protocols (e.g. cross-chain).",
    },
    HostImportCapability {
        module: "a",
        name: "9",
        function: "get_delegated_signers_for_current_auth_check",
        capability_id: "address.get_delegated_signers_for_current_auth_check",
        group: CapabilityGroup::Address,
        min_protocol: 27,
        docs: "Returns a vector of `Address`es of all the delegated signers that have attached signatures to authorize the current account contract invocation. **Important**: These are user-provided inputs and should be treated accordingly, in a similar fashion to the actual signatures. Specifically, the account contract must ensure that these signers actually belong to it, and perform authentication for every one of them via `delegate_account_auth`. This may only be called within `__check_auth` contract function inside a custom account.",
    },
    HostImportCapability {
        module: "a",
        name: "_",
        function: "require_auth_for_args",
        capability_id: "address.require_auth_for_args",
        group: CapabilityGroup::Address,
        min_protocol: 20,
        docs: "Checks if the address has authorized the invocation of the current contract function with the provided arguments. Traps if the invocation hasn't been authorized.",
    },
    HostImportCapability {
        module: "a",
        name: "a",
        function: "delegate_account_auth",
        capability_id: "address.delegate_account_auth",
        group: CapabilityGroup::Address,
        min_protocol: 27,
        docs: "Delegates the custom account authentication to the provided address. This is only available when called within `__check_auth` contract function inside a custom account. This call will require the `address` to have authorized exactly the same call tree as the one being authorized by the current `__check_auth` call. Specifically, the same signature payload and the same context will be passed into `address`s authorization check. Panics if the call has not been authorized, or if called not from within `__check_auth`.",
    },
    HostImportCapability {
        module: "p",
        name: "0",
        function: "prng_bytes_new",
        capability_id: "prng.prng_bytes_new",
        group: CapabilityGroup::Prng,
        min_protocol: 20,
        docs: "Construct a new BytesObject of the given length filled with bytes drawn from the frame-local PRNG.",
    },
    HostImportCapability {
        module: "p",
        name: "1",
        function: "prng_u64_in_inclusive_range",
        capability_id: "prng.prng_u64_in_inclusive_range",
        group: CapabilityGroup::Prng,
        min_protocol: 20,
        docs: "Return a u64 uniformly sampled from the inclusive range [lo,hi] by the frame-local PRNG.",
    },
    HostImportCapability {
        module: "p",
        name: "2",
        function: "prng_vec_shuffle",
        capability_id: "prng.prng_vec_shuffle",
        group: CapabilityGroup::Prng,
        min_protocol: 20,
        docs: "Return a (Fisher-Yates) shuffled clone of a given vector, using the frame-local PRNG.",
    },
    HostImportCapability {
        module: "p",
        name: "_",
        function: "prng_reseed",
        capability_id: "prng.prng_reseed",
        group: CapabilityGroup::Prng,
        min_protocol: 20,
        docs: "Reseed the frame-local PRNG with a given BytesObject, which should be 32 bytes long.",
    },
];

/// Look up capability metadata for a recognized `(module, name)` import
/// pair. Returns `None` for anything not in [`REGISTRY`] — including
/// non-function imports, deprecated codes, and provider-specific imports —
/// which callers must treat as unknown rather than guessing.
pub fn lookup(module: &str, name: &str) -> Option<&'static HostImportCapability> {
    REGISTRY
        .iter()
        .find(|entry| entry.module == module && entry.name == name)
}

/// The number of recognized capabilities in the registry.
pub fn len() -> usize {
    REGISTRY.len()
}

/// A pinned, offline record of the protocol a named network ran at a given
/// date. Aliases resolve to these records, never to a live lookup, so a
/// report is reproducible; pass an explicit protocol number when the live
/// network may have moved on.
#[derive(Debug, Clone, Copy)]
pub struct NetworkSnapshot {
    pub alias: &'static str,
    pub protocol: u32,
    /// Date (YYYY-MM-DD) the protocol was recorded.
    pub as_of: &'static str,
}

/// Documented network snapshots. Update together with [`REGISTRY_VERSION`].
pub const NETWORK_SNAPSHOTS: &[NetworkSnapshot] = &[
    NetworkSnapshot {
        alias: "mainnet",
        protocol: 23,
        as_of: "2025-09-03",
    },
    NetworkSnapshot {
        alias: "testnet",
        protocol: 23,
        as_of: "2025-09-03",
    },
];

/// The deployment target a build is validated against.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct TargetSelection {
    /// What the user selected: a network alias or a protocol number.
    pub selected: String,
    /// The protocol version the selection resolved to.
    pub protocol: u32,
    /// How the selection was resolved (explicit protocol, or a pinned snapshot).
    pub resolution_source: String,
    /// Version of the capability registry used for the validation.
    pub registry_version: u32,
}

/// A recognized capability a build uses that the target does not provide yet.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct ExceedingCapability {
    pub capability_id: String,
    pub min_protocol: u32,
}

/// Target validation result for one build.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct BuildTargetValidation {
    /// `old` or `new`.
    pub build: String,
    /// Highest protocol required by any recognized host import.
    pub minimum_protocol: Option<u32>,
    /// Recognized capabilities newer than the target protocol.
    pub exceeds_target: Vec<ExceedingCapability>,
    /// Things that could not be checked and so reduce confidence. These are
    /// never treated as supported.
    pub coverage_gaps: Vec<String>,
}

impl BuildTargetValidation {
    /// Whether every recognized capability is available on the target.
    pub fn is_compatible(&self) -> bool {
        self.exceeds_target.is_empty()
    }
}

/// Target selection plus the validation of each build.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct TargetValidation {
    pub target: TargetSelection,
    pub builds: Vec<BuildTargetValidation>,
}

/// Resolve a `--target` value: a protocol number (`23`) or a network alias
/// from [`NETWORK_SNAPSHOTS`].
pub fn resolve_target(selected: &str) -> Result<TargetSelection, String> {
    let selected = selected.trim();
    if let Ok(protocol) = selected.parse::<u32>() {
        return Ok(TargetSelection {
            selected: selected.to_string(),
            protocol,
            resolution_source: "explicit protocol version".to_string(),
            registry_version: REGISTRY_VERSION,
        });
    }
    let alias = selected.to_ascii_lowercase();
    match NETWORK_SNAPSHOTS.iter().find(|s| s.alias == alias) {
        Some(snapshot) => Ok(TargetSelection {
            selected: alias,
            protocol: snapshot.protocol,
            resolution_source: format!(
                "pinned offline snapshot recorded {} (may lag the live network)",
                snapshot.as_of
            ),
            registry_version: REGISTRY_VERSION,
        }),
        None => Err(format!(
            "unknown target '{selected}': use a protocol number or one of: {}",
            NETWORK_SNAPSHOTS
                .iter()
                .map(|s| s.alias)
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// Validate one build's host imports and declared environment protocol
/// against `target`.
pub fn validate_build(
    build: &str,
    imports: &[crate::parser::ImportedFunction],
    declared_protocol: Option<u32>,
    target: &TargetSelection,
) -> BuildTargetValidation {
    let mut minimum_protocol = None;
    let mut exceeds_target = Vec::new();
    let mut unknown = Vec::new();
    for import in imports {
        match lookup(&import.module, &import.name) {
            Some(cap) => {
                minimum_protocol = minimum_protocol.max(Some(cap.min_protocol));
                if cap.min_protocol > target.protocol {
                    exceeds_target.push(ExceedingCapability {
                        capability_id: cap.capability_id.to_string(),
                        min_protocol: cap.min_protocol,
                    });
                }
            }
            None => unknown.push(format!("{}::{}", import.module, import.name)),
        }
    }
    exceeds_target.sort_by(|a, b| {
        (a.min_protocol, &a.capability_id).cmp(&(b.min_protocol, &b.capability_id))
    });
    exceeds_target.dedup();

    let mut coverage_gaps = Vec::new();
    if !unknown.is_empty() {
        unknown.sort();
        unknown.dedup();
        coverage_gaps.push(format!(
            "unknown host imports not checked against the target: {}",
            unknown.join(", ")
        ));
    }
    match declared_protocol {
        None => coverage_gaps
            .push("contract environment metadata declares no protocol version".to_string()),
        Some(declared) if declared > target.protocol => coverage_gaps.push(format!(
            "contract was built for protocol {declared}, newer than target protocol {}",
            target.protocol
        )),
        Some(_) => {}
    }

    BuildTargetValidation {
        build: build.to_string(),
        minimum_protocol,
        exceeds_target,
        coverage_gaps,
    }
}

/// Generate the full capability registry reference as Markdown, grouped by
/// [`CapabilityGroup`] and ordered by protocol version within each group.
pub fn generate_markdown_reference() -> String {
    let mut md = String::new();
    md.push_str("# Soroban Host Import Capability Reference\n\n");
    md.push_str(&format!(
        "Registry version `{}`. Generated from `soroban-env-common/env.json` \
         in [stellar/rs-soroban-env](https://github.com/stellar/rs-soroban-env). \
         See [Updating the Capability Registry](capability-registry.md) for the \
         regeneration process.\n\n",
        REGISTRY_VERSION
    ));
    md.push_str(&format!(
        "{} recognized host imports across {} capability groups. Baseline protocol: `{}`.\n\n",
        REGISTRY.len(),
        [
            CapabilityGroup::Context,
            CapabilityGroup::Int,
            CapabilityGroup::Map,
            CapabilityGroup::Vec,
            CapabilityGroup::Ledger,
            CapabilityGroup::Call,
            CapabilityGroup::Buf,
            CapabilityGroup::Crypto,
            CapabilityGroup::Address,
            CapabilityGroup::Prng,
        ]
        .len(),
        BASELINE_PROTOCOL,
    ));

    let groups = [
        CapabilityGroup::Context,
        CapabilityGroup::Int,
        CapabilityGroup::Map,
        CapabilityGroup::Vec,
        CapabilityGroup::Ledger,
        CapabilityGroup::Call,
        CapabilityGroup::Buf,
        CapabilityGroup::Crypto,
        CapabilityGroup::Address,
        CapabilityGroup::Prng,
    ];

    for group in groups {
        let mut entries: Vec<&HostImportCapability> = REGISTRY
            .iter()
            .filter(|entry| entry.group == group)
            .collect();
        entries.sort_by_key(|entry| (entry.min_protocol, entry.capability_id));

        md.push_str(&format!("## {}\n\n", group.as_str()));
        md.push_str("| Wire Import | Capability ID | Min Protocol | Description |\n");
        md.push_str("| --- | --- | --- | --- |\n");
        for entry in entries {
            md.push_str(&format!(
                "| `{}::{}` | `{}` | {} | {} |\n",
                entry.module,
                entry.name,
                entry.capability_id,
                entry.min_protocol,
                entry.docs.replace('|', "\\|"),
            ));
        }
        md.push('\n');
    }

    md
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_non_empty() {
        assert!(REGISTRY.len() > 100, "expected the full host function set");
    }

    #[test]
    fn no_duplicate_wire_keys() {
        let mut seen = std::collections::HashSet::new();
        for entry in REGISTRY {
            assert!(
                seen.insert((entry.module, entry.name)),
                "duplicate wire import ({}, {})",
                entry.module,
                entry.name
            );
        }
    }

    #[test]
    fn no_duplicate_capability_ids() {
        let mut seen = std::collections::HashSet::new();
        for entry in REGISTRY {
            assert!(
                seen.insert(entry.capability_id),
                "duplicate capability id {}",
                entry.capability_id
            );
        }
    }

    #[test]
    fn every_entry_meets_baseline_protocol() {
        for entry in REGISTRY {
            assert!(
                entry.min_protocol >= BASELINE_PROTOCOL,
                "{} claims min_protocol {} below baseline {}",
                entry.capability_id,
                entry.min_protocol,
                BASELINE_PROTOCOL
            );
        }
    }

    #[test]
    fn lookup_finds_known_storage_put() {
        let cap = lookup("l", "_").expect("put_contract_data must be recognized");
        assert_eq!(cap.function, "put_contract_data");
        assert_eq!(cap.group, CapabilityGroup::Ledger);
    }

    #[test]
    fn lookup_returns_none_for_unknown_import() {
        assert!(lookup("z", "not_a_real_import").is_none());
        assert!(lookup("l", "not_a_real_export_code").is_none());
    }

    #[test]
    fn generated_markdown_matches_committed_file() {
        let generated = generate_markdown_reference();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("docs")
            .join("capability-reference.md");
        let committed = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("Failed to read {}: {}", path.display(), e));

        if generated != committed.replace("\r\n", "\n") {
            let tmp = std::env::temp_dir().join("capability-reference.generated.md");
            std::fs::write(&tmp, &generated).expect("Failed to write generated content");
            panic!(
                "docs/capability-reference.md is out of date!\n\
                 Generated content written to {}.\n\
                 To update: cp {} {}",
                tmp.display(),
                tmp.display(),
                path.display()
            );
        }
    }
}

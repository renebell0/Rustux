//! Hand-crafted edge machines (ported from machines_edge.h).

pub static M_SEQ: [u8; 8] = [0, 48, 0, 2, 0, 2, 32, 29];
pub static M_SEQOF: [u8; 6] = [0, 48, 9, 34, 2, 29];
pub static M_JUMP: [u8; 11] = [0, 48, 4, 160, 7, 32, 29, 0, 2, 32, 40];
pub static M_ACT: [u8; 8] = [2, 2, 0, 31, 1, 30, 2, 29];
pub static M_COND: [u8; 6] = [17, 6, 17, 2, 28, 29];
pub static M_INDEF: [u8; 5] = [0, 48, 8, 32, 29];
pub static M_SETOF: [u8; 6] = [0, 48, 9, 35, 2, 29];
pub static M_OVERRUN: [u8; 2] = [0, 48];
pub static M_JUMPOVER: [u8; 3] = [4, 2, 0];
pub static M_CONSUNDER: [u8; 2] = [32, 29];
pub static M_JUMPUNDER: [u8; 1] = [40];
pub static M_RESERVED: [u8; 2] = [0, 29];

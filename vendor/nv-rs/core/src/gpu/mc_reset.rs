//! GV100 OBJMC engine reset: the function at OBJMC+130, _nv043609rm, with the
//! OBJMC functions it calls at +138 (_nv043605rm), +140 (_nv043583rm) and +148
//! (_nv043623rm), the GV100 OBJBIF functions at +608 (_nv017686rm) and +610
//! (_nv017682rm) that clear and restore the bus-master bit through the BAR0
//! configuration window, and the interrupt-enable snapshot _nv037727rm with
//! the GV100 Intr functions at +3a0 (_nv037574rm) and +150 (_nv037527rm).
//!
//! The first-open wrapper _nv000790rm calls it with every engine listed and a
//! zero delay argument, which takes the full-reset branch.
use super::bringup::ExecutedStatus;
use crate::gpu::registers::{RegisterIo, PCFG_BASE};
use nv_rs_abi::NvStatus;

pub const PMC_ENABLE: u32 = 0x200;
pub const PMC_INTR_EN_0: u32 = 0x140;
/// PCI command register in the BAR0 configuration window.
pub const PCI_COMMAND: u32 = PCFG_BASE + 4;
pub const PCI_COMMAND_BUS_MASTER: u32 = 4;
/// Number of engine bits in the list, the length passed to the list helpers.
pub const ENGINE_BITS: u32 = 0xb3;
/// PMC enable bits toggled for the listed engines 0x54, 4, 2 and 0xd.
pub const ENGINE_54_ENABLE: u32 = 0x1000;
pub const ENGINE_4_ENABLE: u32 = 0x100;
pub const ENGINE_2_ENABLE: u32 = 0x4000_0000;
pub const ENGINE_D_ENABLE: u32 = 0x20;
/// First of the twenty CE engines whose reset bit comes from the FIFO.
pub const FIRST_CE_ENGINE: u32 = 0xf;
pub const CE_ENGINES: u32 = 0x14;
/// Engine descriptor of CE instance 0; the instance is in the low byte.
pub const CE_ENGINE_DESCRIPTOR: u32 = 0x793c_eb00;
/// Arguments of the diagnostics _nv043605rm makes when the FIFO fails.
pub const LOG_MODULE: u32 = 0x0e35_98f4;
pub const LOG_LOCATION: u32 = 0x0036_1000;
pub const LOG_LINE: u32 = 0x36;
const SETTLE_US: u32 = 2;

/// Engine bit vector of `ENGINE_BITS` bits, in the original word layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineList(pub [u64; 3]);

impl EngineList {
    /// _nv017895rm: every engine listed.
    pub const fn all() -> Self {
        Self([u64::MAX, u64::MAX, (1 << (ENGINE_BITS - 128)) - 1])
    }
    /// _nv017899rm: every one of the `ENGINE_BITS` bits is set. Bits above
    /// the length are ignored.
    pub const fn is_all(self) -> bool {
        let last = Self::all().0[2];
        self.0[0] == u64::MAX && self.0[1] == u64::MAX && self.0[2] & last == last
    }
    /// _nv017901rm for an engine below `ENGINE_BITS`, the only kind tested here.
    const fn lists(self, engine: u32) -> bool {
        self.0[(engine >> 6) as usize] >> (engine & 0x3f) & 1 != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inputs {
    /// Byte 190a of the GPU+1f70 object; `None` when that object is absent.
    pub gpu_1f70_190a: Option<bool>,
    pub gpu_52fc: bool,
    pub gpu_6d29: bool,
    /// Byte 7f9 of the GPU+2328 object; `None` when that object is absent.
    pub gpu_2328_7f9: Option<bool>,
    /// GPU+69e4: the value 3 makes the interrupt-enable snapshot zero without
    /// reading the register.
    pub gpu_69e4: u32,
    /// GPU+dec: when non-zero, a mask applied to the interrupt-enable word.
    pub gpu_dec: u32,
}

/// Fields the routine stores, named by original offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    /// GPU+96c: cleared at entry and set at exit when engine 4 is listed.
    pub gpu_96c: u8,
    /// GPU+de8: PMC enable read back after the full reset.
    pub gpu_de8: u32,
    /// OBJMC+1c0: stored by the full reset only.
    pub mc_1c0: u32,
    /// Word 2358 of the GPU+1e90 object: the PCI command word read at entry
    /// and written back at exit.
    pub kernel_bif_2358: u32,
    /// Word 16d0 of the Intr object at GPU+2110, stored by the full reset.
    pub intr_16d0: u32,
}

pub trait Services: RegisterIo {
    /// _nv049598rm.
    fn delay_us(&mut self, microseconds: u32) -> Result<(), NvStatus>;
    /// The function at +1b8 of the FIFO object _nv030608rm returns, called
    /// with input type 0 and output type 6: the PMC enable bit number for the
    /// CE engine `descriptor`. An executed failure is the inner error and must
    /// carry a non-zero status.
    fn fifo_engine_reset_bit(&mut self, descriptor: u32)
        -> Result<Result<u32, NvStatus>, NvStatus>;
    /// The function at +180 of the GPU+1f60 timer object (GV100 _nv059553rm).
    /// The original discards its result.
    fn timer_slot_180(&mut self, argument: u32) -> Result<ExecutedStatus, NvStatus>;
    /// The function at +220 of the GPU+1f78 bus object (GV100 _nv018640rm,
    /// `bus_stage::load_slot_220`). The original discards its result.
    fn bus_slot_220(&mut self) -> Result<ExecutedStatus, NvStatus>;
    /// _nv047869rm(module, location, status).
    fn log_status(&mut self, module: u32, location: u32, status: NvStatus) -> Result<(), NvStatus>;
    /// _nv046747rm(status, line).
    fn nv046747(&mut self, status: NvStatus, line: u32) -> Result<(), NvStatus>;
}

/// _nv037527rm: classifies the interrupt-enable word.
pub const fn interrupt_enable_state(enable: u32, gpu_dec: u32) -> u32 {
    let enable = if gpu_dec != 0 {
        enable & gpu_dec
    } else {
        enable
    };
    if enable & 0xffff_fdff == 0 {
        0
    } else if enable == 0x7fff_ffff {
        1
    } else if enable == 0x8000_0000 {
        2
    } else {
        3
    }
}

/// _nv043605rm: clears, or with `enable` sets, the reset bit of every listed
/// CE engine. It stops at the first FIFO failure; the caller ignores that.
fn ce_engines<S: Services>(
    services: &mut S,
    engines: EngineList,
    value: &mut u32,
    enable: bool,
) -> Result<(), NvStatus> {
    for instance in 0..CE_ENGINES {
        if !engines.lists(FIRST_CE_ENGINE + instance) {
            continue;
        }
        match services.fifo_engine_reset_bit(CE_ENGINE_DESCRIPTOR | instance)? {
            Ok(bit) => {
                let mask = 1 << (bit & 0x1f);
                *value &= !mask;
                if enable {
                    *value |= mask;
                }
            }
            Err(status) => {
                services.log_status(LOG_MODULE, LOG_LOCATION, status)?;
                services.nv046747(status, LOG_LINE)?;
                return Ok(());
            }
        }
    }
    Ok(())
}

fn full_reset<S: Services>(
    services: &mut S,
    inputs: Inputs,
    state: &mut State,
    keep_engine_2: bool,
) -> Result<(), NvStatus> {
    let alternate = inputs.gpu_52fc && inputs.gpu_6d29;
    let mut value = services.read32(PMC_ENABLE)? & !(ENGINE_54_ENABLE | ENGINE_4_ENABLE);
    services.write32(PMC_ENABLE, value)?;
    services.delay_us(SETTLE_US)?;
    if alternate {
        value &= 0xffef_ffff;
    }
    value |= ENGINE_54_ENABLE | ENGINE_4_ENABLE;
    services.write32(PMC_ENABLE, value)?;
    services.delay_us(SETTLE_US)?;
    let enabled = services.read32(PMC_ENABLE)?;
    state.mc_1c0 = if alternate {
        enabled
    } else {
        enabled | 0x0010_0000
    } | 0x2000_000c;
    if inputs.gpu_2328_7f9 == Some(true) {
        // _nv043583rm.
        state.mc_1c0 |= 0x0200_0000;
    }
    // _nv037727rm.
    state.intr_16d0 = if inputs.gpu_69e4 == 3 {
        0
    } else {
        interrupt_enable_state(services.read32(PMC_INTR_EN_0)?, inputs.gpu_dec)
    };
    let mut value = if keep_engine_2 {
        0xffff_ffff
    } else {
        !ENGINE_2_ENABLE
    };
    if alternate {
        value &= 0xffef_ffff;
    }
    services.write32(PMC_ENABLE, value)?;
    state.gpu_de8 = services.read32(PMC_ENABLE)?;
    Ok(())
}

fn partial_reset<S: Services>(
    services: &mut S,
    engines: EngineList,
    delay: u32,
    keep_engine_2: bool,
) -> Result<(), NvStatus> {
    let saved = services.read32(PMC_ENABLE)?;
    let mut selected = 0;
    if engines.lists(0x54) {
        selected |= ENGINE_54_ENABLE;
    }
    if engines.lists(4) {
        selected |= ENGINE_4_ENABLE;
    }
    if engines.lists(2) && keep_engine_2 {
        selected |= ENGINE_2_ENABLE;
    }
    let mut value = saved & !selected;
    if engines.lists(0xd) {
        // _nv043623rm with a clear request. The bit is not set again below.
        value &= !ENGINE_D_ENABLE;
    }
    ce_engines(services, engines, &mut value, false)?;
    services.write32(PMC_ENABLE, value)?;
    services.delay_us(SETTLE_US)?;
    services.timer_slot_180(delay.wrapping_mul(1000))?;
    value |= selected;
    ce_engines(services, engines, &mut value, true)?;
    services.write32(PMC_ENABLE, saved & value)?;
    services.delay_us(SETTLE_US)
}

/// _nv043609rm(gpu, mc, engines, delay). Returns the executed original
/// status, which is always success. A provider failure is the outer error;
/// `state` then holds the stores made up to that point.
pub fn reset_engines<S: Services>(
    services: &mut S,
    inputs: Inputs,
    state: &mut State,
    engines: EngineList,
    delay: u32,
) -> Result<NvStatus, NvStatus> {
    let keep_engine_2 = inputs.gpu_1f70_190a == Some(false);
    // _nv017686rm. Its GV100 configuration read cannot fail for index 4.
    state.kernel_bif_2358 = services.read32(PCI_COMMAND)?;
    services.write32(PCI_COMMAND, state.kernel_bif_2358 & !PCI_COMMAND_BUS_MASTER)?;
    if engines.lists(4) {
        state.gpu_96c = 0;
    }
    if engines.is_all() {
        full_reset(services, inputs, state, keep_engine_2)?;
    } else {
        partial_reset(services, engines, delay, keep_engine_2)?;
    }
    if engines.lists(4) {
        state.gpu_96c = 1;
    }
    // _nv017682rm.
    services.write32(PCI_COMMAND, state.kernel_bif_2358)?;
    services.bus_slot_220()?;
    Ok(NvStatus::OK)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{format, string::String, vec::Vec};

    const FILL: u32 = 0x7777_7777;

    struct Model {
        reads: Vec<u32>,
        trace: Vec<String>,
        fifo_base: u32,
        fifo_step: u32,
        fifo_fail: u32,
        fifo_status: u32,
        service_status: u32,
        fail_timer: bool,
    }
    impl Model {
        fn new(reads: &[u32]) -> Self {
            Self {
                reads: reads.to_vec(),
                trace: Vec::new(),
                fifo_base: 0,
                fifo_step: 1,
                fifo_fail: 0xff,
                fifo_status: 0,
                service_status: 0,
                fail_timer: false,
            }
        }
    }
    impl RegisterIo for Model {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            let value = self.reads.remove(0);
            self.trace.push(format!("r:{offset:x}:{value:x}"));
            Ok(value)
        }
        fn write32(&mut self, offset: u32, value: u32) -> Result<(), NvStatus> {
            self.trace.push(format!("w:{offset:x}:{value:x}"));
            Ok(())
        }
    }
    impl Services for Model {
        fn delay_us(&mut self, microseconds: u32) -> Result<(), NvStatus> {
            self.trace.push(format!("t:{microseconds:x}"));
            Ok(())
        }
        fn fifo_engine_reset_bit(
            &mut self,
            descriptor: u32,
        ) -> Result<Result<u32, NvStatus>, NvStatus> {
            let instance = descriptor & 0xff;
            if instance == self.fifo_fail {
                self.trace
                    .push(format!("f:{descriptor:x}:{:x}", self.fifo_status));
                return Ok(Err(NvStatus(self.fifo_status)));
            }
            let bit = self
                .fifo_base
                .wrapping_add(instance.wrapping_mul(self.fifo_step));
            self.trace.push(format!("f:{descriptor:x}:0:{bit:x}"));
            Ok(Ok(bit))
        }
        fn timer_slot_180(&mut self, argument: u32) -> Result<ExecutedStatus, NvStatus> {
            if self.fail_timer {
                return Err(NvStatus::NOT_SUPPORTED);
            }
            self.trace.push(format!("d:{argument:x}"));
            Ok(ExecutedStatus::completed(NvStatus(self.service_status)))
        }
        fn bus_slot_220(&mut self) -> Result<ExecutedStatus, NvStatus> {
            self.trace.push("b220".into());
            Ok(ExecutedStatus::completed(NvStatus(self.service_status)))
        }
        fn log_status(
            &mut self,
            module: u32,
            location: u32,
            status: NvStatus,
        ) -> Result<(), NvStatus> {
            self.trace
                .push(format!("log:{module:x}:{location:x}:{:x}", status.0));
            Ok(())
        }
        fn nv046747(&mut self, status: NvStatus, line: u32) -> Result<(), NvStatus> {
            self.trace.push(format!("nv046747:{:x}:{line:x}", status.0));
            Ok(())
        }
    }

    const PLAIN: Inputs = Inputs {
        gpu_1f70_190a: None,
        gpu_52fc: false,
        gpu_6d29: false,
        gpu_2328_7f9: None,
        gpu_69e4: 0,
        gpu_dec: 0,
    };
    const UNSET: State = State {
        gpu_96c: 0x77,
        gpu_de8: FILL,
        mc_1c0: FILL,
        kernel_bif_2358: FILL,
        intr_16d0: FILL,
    };

    #[test]
    fn first_open_reset_reproduces_the_physical_register_sequence() {
        // Values traced from the original driver on a physical V100.
        let mut model = Model::new(&[0x10_0506, 0x4200_1120, 0x4200_1120, 0, 0x1fec_dff1]);
        let mut state = UNSET;
        assert_eq!(
            reset_engines(&mut model, PLAIN, &mut state, EngineList::all(), 0),
            Ok(NvStatus::OK)
        );
        assert_eq!(
            model.trace,
            [
                "r:88004:100506",
                "w:88004:100502",
                "r:200:42001120",
                "w:200:42000020",
                "t:2",
                "w:200:42001120",
                "t:2",
                "r:200:42001120",
                "r:140:0",
                "w:200:bfffffff",
                "r:200:1fecdff1",
                "w:88004:100506",
                "b220"
            ]
        );
        assert_eq!(
            state,
            State {
                gpu_96c: 1,
                gpu_de8: 0x1fec_dff1,
                mc_1c0: 0x6210_112c,
                kernel_bif_2358: 0x10_0506,
                intr_16d0: 0,
            }
        );
    }

    #[test]
    fn partial_reset_leaves_the_engine_d_bit_clear() {
        let mut model = Model::new(&[0x10_0506, 0xffff_ffff]);
        let mut state = UNSET;
        let engines = EngineList([1 << 0xd | 1 << 4, 0, 0]);
        assert_eq!(
            reset_engines(&mut model, PLAIN, &mut state, engines, 3),
            Ok(NvStatus::OK)
        );
        assert_eq!(
            model.trace,
            [
                "r:88004:100506",
                "w:88004:100502",
                "r:200:ffffffff",
                "w:200:fffffedf",
                "t:2",
                "d:bb8",
                "w:200:ffffffdf",
                "t:2",
                "w:88004:100506",
                "b220"
            ]
        );
        assert_eq!(state.gpu_96c, 1);
        assert_eq!(state.mc_1c0, FILL);
    }

    #[test]
    fn unavailable_timer_stops_with_bus_mastering_still_off() {
        let mut model = Model::new(&[0x10_0506, 0xffff_ffff]);
        model.fail_timer = true;
        let mut state = UNSET;
        let engines = EngineList([1 << 4, 0, 0]);
        assert_eq!(
            reset_engines(&mut model, PLAIN, &mut state, engines, 0),
            Err(NvStatus::NOT_SUPPORTED)
        );
        assert_eq!(
            model.trace,
            [
                "r:88004:100506",
                "w:88004:100502",
                "r:200:ffffffff",
                "w:200:fffffeff",
                "t:2"
            ]
        );
        assert_eq!(state.gpu_96c, 0);
        assert_eq!(state.kernel_bif_2358, 0x10_0506);
    }

    #[test]
    #[ignore = "requires the hash-pinned original MC reset oracle"]
    fn compare_original_mc_reset() {
        let path = std::env::var_os("NV_RS_MC_RESET_ORACLE").expect("generate the oracle first");
        let fixture = std::fs::read_to_string(path).unwrap();
        let (mut count, mut full) = (0, 0);
        for line in fixture.lines() {
            let fields: Vec<&str> = line.split(';').collect();
            let [inputs, reads, status, expected_state, expected] = fields.as_slice() else {
                panic!("malformed MC reset oracle");
            };
            let words: Vec<u64> = inputs
                .split_whitespace()
                .map(|word| u64::from_str_radix(word, 16).unwrap())
                .collect();
            let [e0, e1, e2, delay, child, byte_190a, gpu_52fc, gpu_6d29, pmu, byte_7f9, gpu_69e4, gpu_dec, gpu_96c, fifo_base, fifo_step, fifo_fail, fifo_status, service_status] =
                words.as_slice()
            else {
                panic!("malformed MC reset oracle");
            };
            let reads: Vec<u32> = reads
                .split_whitespace()
                .map(|word| u32::from_str_radix(word, 16).unwrap())
                .collect();
            let mut model = Model::new(&reads);
            model.fifo_base = *fifo_base as u32;
            model.fifo_step = *fifo_step as u32;
            model.fifo_fail = *fifo_fail as u32;
            model.fifo_status = *fifo_status as u32;
            model.service_status = *service_status as u32;
            let mut state = State {
                gpu_96c: *gpu_96c as u8,
                ..UNSET
            };
            let engines = EngineList([*e0, *e1, *e2]);
            let outcome = reset_engines(
                &mut model,
                Inputs {
                    gpu_1f70_190a: (*child != 0).then_some(*byte_190a != 0),
                    gpu_52fc: *gpu_52fc != 0,
                    gpu_6d29: *gpu_6d29 != 0,
                    gpu_2328_7f9: (*pmu != 0).then_some(*byte_7f9 != 0),
                    gpu_69e4: *gpu_69e4 as u32,
                    gpu_dec: *gpu_dec as u32,
                },
                &mut state,
                engines,
                *delay as u32,
            )
            .unwrap();
            assert_eq!(
                outcome.0,
                u32::from_str_radix(status, 16).unwrap(),
                "{line}"
            );
            assert!(model.reads.is_empty(), "{line}");
            assert_eq!(model.trace.join(" "), *expected, "{line}");
            let actual = [
                u32::from(state.gpu_96c),
                state.gpu_de8,
                state.mc_1c0,
                state.kernel_bif_2358,
                state.intr_16d0,
            ]
            .map(|word| format!("{word:x}"))
            .join(" ");
            assert_eq!(actual, *expected_state, "{line}");
            full += usize::from(engines.is_all());
            count += 1;
        }
        assert_eq!((count, full), (1843, 881));
    }
}

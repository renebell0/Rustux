//! Raw PROM acquisition subset of original `_nv059933rm`.
//! This does not validate, normalize, or choose a VBIOS image source.
use super::{registers::RegisterIo, RuntimeVariant};
use nv_rs_abi::NvStatus;

pub const PROM_BASE: u32 = 0x0030_0000;
pub const GV100_MAX_BYTES: usize = 0x0008_0000;

/// Selected physical policy, not proof that PROM is the winning VBIOS source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PromSelection {
    max_bytes: usize,
}
impl PromSelection {
    /// Exact known GV100 PF monolithic subset. Architecture/implementation must
    /// come from the owning GPU's admitted boot tuple, not a user request.
    pub fn select(
        architecture: u32,
        implementation: u32,
        runtime: RuntimeVariant,
    ) -> Result<Self, NvStatus> {
        if architecture != 0x14 || implementation != 0 || runtime != RuntimeVariant::PfMonolithic {
            return Err(NvStatus::NOT_SUPPORTED);
        }
        // _nv006045rm chipHal35 +198 selects _nv057325rm (true).
        // _nv059975rm VBIOS +158 supplies the acquisition capacity.
        Ok(Self {
            max_bytes: GV100_MAX_BYTES,
        })
    }
    pub const fn max_bytes(self) -> usize {
        self.max_bytes
    }
    pub fn validate_length(self, bytes: usize) -> Result<(), NvStatus> {
        if bytes == 0 {
            return Err(NvStatus(0x57));
        }
        if bytes > self.max_bytes || !bytes.is_multiple_of(4) {
            return Err(NvStatus::NOT_SUPPORTED);
        }
        Ok(())
    }
    /// Copy a complete aligned prefix. The original has separate byte-tail
    /// accessors; this subset rejects tails rather than substitute wider MMIO.
    /// The destination may be partially changed on failure and must not be
    /// published. Caller owns lifetime and the GPU operation lock throughout.
    pub fn capture<I: RegisterIo>(
        self,
        io: &mut I,
        destination: &mut [u8],
    ) -> Result<(), NvStatus> {
        self.capture_range(io, 0, destination)
    }
    pub fn validate_range(self, offset: u32, bytes: usize) -> Result<(), NvStatus> {
        self.validate_length(bytes)?;
        if offset & 3 != 0
            || (offset as usize)
                .checked_add(bytes)
                .is_none_or(|end| end > self.max_bytes)
        {
            return Err(NvStatus::NOT_SUPPORTED);
        }
        Ok(())
    }
    /// Aligned range in the admitted physical PROM aperture. KernelBif shadow
    /// 0x88000..0x89000 cannot intercept these GV100 PF addresses.
    pub fn capture_range<I: RegisterIo>(
        self,
        io: &mut I,
        offset: u32,
        destination: &mut [u8],
    ) -> Result<(), NvStatus> {
        self.validate_range(offset, destination.len())?;
        for (index, chunk) in destination.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let value = io.read32(PROM_BASE + offset + (index as u32) * 4)?;
            chunk.copy_from_slice(&value.to_le_bytes());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Io {
        reads: usize,
        fail: Option<usize>,
    }
    impl RegisterIo for Io {
        fn read32(&mut self, offset: u32) -> Result<u32, NvStatus> {
            assert_eq!(offset, PROM_BASE + self.reads as u32 * 4);
            self.reads += 1;
            if self.fail == Some(self.reads) {
                return Err(NvStatus(0x40));
            }
            Ok(offset ^ 0x1234_5678)
        }
        fn write32(&mut self, _: u32, _: u32) -> Result<(), NvStatus> {
            panic!("ROM capture cannot write registers")
        }
    }
    #[test]
    fn source_requires_actual_supported_physical_policy() {
        for runtime in [RuntimeVariant::Vf, RuntimeVariant::PfKernelOnly] {
            assert!(PromSelection::select(0x14, 0, runtime).is_err());
        }
        assert!(PromSelection::select(0x14, 1, RuntimeVariant::PfMonolithic).is_err());
        assert!(PromSelection::select(0x15, 0, RuntimeVariant::PfMonolithic).is_err());
    }
    #[test]
    fn aligned_capture_and_failure_are_explicit() {
        let source = PromSelection::select(0x14, 0, RuntimeVariant::PfMonolithic).unwrap();
        let mut io = Io {
            reads: 0,
            fail: None,
        };
        let mut bytes = [0; 12];
        source.capture(&mut io, &mut bytes).unwrap();
        assert_eq!(io.reads, 3);
        assert_eq!(&bytes[..4], &(PROM_BASE ^ 0x1234_5678).to_le_bytes());
        io.reads = 0;
        io.fail = Some(2);
        assert_eq!(source.capture(&mut io, &mut bytes), Err(NvStatus(0x40)));
        assert_eq!(io.reads, 2);
    }
    #[test]
    fn empty_large_and_byte_tails_do_not_access_hardware() {
        let source = PromSelection::select(0x14, 0, RuntimeVariant::PfMonolithic).unwrap();
        assert_eq!(source.max_bytes(), 0x80000);
        assert_eq!(source.validate_length(0), Err(NvStatus(0x57)));
        assert!(source.validate_length(0x80004).is_err());
        let mut io = Io {
            reads: 0,
            fail: None,
        };
        assert!(source.capture(&mut io, &mut [0; 3]).is_err());
        assert_eq!(io.reads, 0);
        assert!(source.validate_length(0x80000).is_ok());
    }
}

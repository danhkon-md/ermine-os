use core::arch::x86_64::__cpuid;

pub struct CpuInfo {
    vendor: [u8; 12],
    pub has_vmx: bool,
    pub has_svm: bool,
    pub has_npt: bool,
    pub svm_rev: u8,
    pub svm_nasid: u32,
}

impl CpuInfo {
    pub fn detect() -> Self {
        let basic = __cpuid(0x0000_0000);
        let max_basic_leaf = basic.eax;

        let mut vendor = [0u8; 12];
        vendor[0..4].copy_from_slice(&basic.ebx.to_le_bytes());
        vendor[4..8].copy_from_slice(&basic.edx.to_le_bytes());
        vendor[8..12].copy_from_slice(&basic.ecx.to_le_bytes());

        // Intel VT-x (VMX): hoja 0x00000001, ECX bit 5
        let has_vmx = if max_basic_leaf >= 0x0000_0001 {
            (__cpuid(0x0000_0001).ecx & (1 << 5)) != 0
        } else {
            false
        };

        // Hojas extendidas (AMD-V / SVM y NPT)
        let max_ext_leaf = __cpuid(0x8000_0000).eax;

        // AMD-V (SVM): hoja 0x80000001, ECX bit 2
        let has_svm = if max_ext_leaf >= 0x8000_0001 {
            (__cpuid(0x8000_0001).ecx & (1 << 2)) != 0
        } else {
            false
        };

        // NPT (Nested Paging): hoja 0x8000000A, EDX bit 0
        let (has_npt, svm_rev, svm_nasid) = if has_svm && max_ext_leaf >= 0x8000_000A {
            let svm = __cpuid(0x8000_000A);
            ((svm.edx & 1) != 0, (svm.eax & 0xFF) as u8, svm.ebx)
        } else {
            (false, 0, 0)
        };

        Self {
            vendor,
            has_vmx,
            has_svm,
            has_npt,
            svm_rev,
            svm_nasid,
        }
    }

    pub fn vendor_bytes(&self) -> [u8; 12] {
        self.vendor
    }

    pub fn vendor_str(&self) -> &str {
        core::str::from_utf8(&self.vendor).unwrap_or("<invalid>")
    }
}

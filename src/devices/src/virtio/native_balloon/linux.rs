pub(crate) struct ReplacedMappings {
    pub(crate) islands: Vec<(usize, usize)>,
    pub(crate) island_limit: Option<usize>,
}

impl ReplacedMappings {
    const VMM_MAPPING_RESERVE: usize = 1024;

    pub(crate) fn new() -> Self {
        Self {
            islands: Vec::new(),
            island_limit: None,
        }
    }

    fn host_island_limit() -> std::io::Result<usize> {
        let maximum = std::fs::read_to_string("/proc/sys/vm/max_map_count")?
            .trim()
            .parse::<usize>()
            .map_err(std::io::Error::other)?;
        let current = std::fs::read_to_string("/proc/self/maps")?.lines().count();
        Ok(maximum
            .saturating_sub(current)
            .saturating_sub(Self::VMM_MAPPING_RESERVE)
            / 2)
    }

    pub(crate) fn discard(
        &mut self,
        host: *mut u8,
        len: usize,
    ) -> Result<bool, vm_memory::GuestMemoryError> {
        let start = host as usize;
        let end = start.checked_add(len).ok_or_else(|| {
            vm_memory::GuestMemoryError::IOError(std::io::Error::other("discard address overflow"))
        })?;
        let first = self.islands.partition_point(|&(_, end)| end < start);
        let last = self.islands.partition_point(|&(start, _)| start <= end);
        let count = self.islands.len() - (last - first) + 1;
        let limit = *self
            .island_limit
            .get_or_insert_with(|| match Self::host_island_limit() {
                Ok(limit) => limit,
                Err(error) => {
                    log::warn!("balloon: cannot determine replacement mapping budget: {error}");
                    0
                }
            });
        if count > limit && count > self.islands.len() {
            return Ok(false);
        }
        if count > self.islands.len() && self.islands.try_reserve(1).is_err() {
            return Ok(false);
        }
        // nix::sys::mman is not enabled in this crate. File-private advice would resurrect bytes.
        let mapped = unsafe {
            libc::mmap(
                host.cast(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_FIXED | libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOMEM) {
                return Ok(false);
            }
            return Err(vm_memory::GuestMemoryError::IOError(error));
        }
        if mapped != host.cast() {
            return Err(vm_memory::GuestMemoryError::IOError(std::io::Error::other(
                "fixed discard mapping returned a different address",
            )));
        }
        let merged_start = self
            .islands
            .get(first)
            .filter(|_| first < last)
            .map_or(start, |&(previous, _)| previous.min(start));
        let merged_end = self
            .islands
            .get(last.wrapping_sub(1))
            .filter(|_| first < last)
            .map_or(end, |&(_, previous)| previous.max(end));
        self.islands.drain(first..last);
        self.islands.insert(first, (merged_start, merged_end));
        Ok(true)
    }
}

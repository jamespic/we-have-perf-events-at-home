use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use nix::sys::ptrace;
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;

#[derive(Parser)]
#[command(name = "peah", about = "A ptrace-based profiler for Linux x86_64")]
struct Args {
    /// Where to save the results to. Defaults to stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Output format: flamegraph SVG or raw samples
    #[arg(long, default_value = "flamegraph")]
    format: OutputFormat,

    /// How often to sample, in Hz
    #[arg(short = 'F', long, default_value = "97")]
    frequency: u32,

    /// Also profile threads of the target processes
    #[arg(short, long)]
    threads: bool,

    /// PIDs to profile
    #[arg(required = true)]
    pids: Vec<i32>,
}

#[derive(Clone, ValueEnum)]
enum OutputFormat {
    Flamegraph,
    Raw,
}

/// A memory mapping entry from /proc/pid/maps
#[derive(Clone)]
struct MemoryMapping {
    start: u64,
    end: u64,
    executable: bool,
    offset: u64,
    path: Option<String>,
}

/// A resolved symbol
struct Symbol {
    start: u64,
    end: u64,
    name: String,
}

/// Holds all symbol information for a process
struct SymbolTable {
    /// Symbols keyed by start address
    symbols: BTreeMap<u64, Symbol>,
    /// Mappings keyed by start address
    mappings: BTreeMap<u64, MemoryMapping>,
}

impl SymbolTable {
    fn new() -> Self {
        Self {
            symbols: BTreeMap::new(),
            mappings: BTreeMap::new(),
        }
    }

    fn resolve(&self, addr: u64) -> String {
        // Find the symbol with the largest start address <= addr
        if let Some((_, sym)) = self.symbols.range(..=addr).next_back() {
            if addr < sym.end {
                return format!("{}+0x{:x}", sym.name, addr - sym.start);
            }
        }
        // No symbol found — include the containing file if known
        if let Some(mapping) = self.find_mapping(addr) {
            if let Some(ref path) = mapping.path {
                let offset_in_file = addr - mapping.start + mapping.offset;
                return format!("[{}+0x{:x}]", path, offset_in_file);
            }
        }
        format!("0x{:x}", addr)
    }

    fn is_executable(&self, addr: u64) -> bool {
        if let Some((_, m)) = self.mappings.range(..=addr).next_back() {
            m.executable && addr < m.end
        } else {
            false
        }
    }

    fn find_mapping(&self, addr: u64) -> Option<&MemoryMapping> {
        if let Some((_, m)) = self.mappings.range(..=addr).next_back() {
            if addr < m.end {
                return Some(m);
            }
        }
        None
    }
}

/// Parse /proc/pid/maps and return memory mappings.
///
/// Each line of /proc/pid/maps has the format:
///   address           perms offset  dev   inode   pathname
///   08048000-08056000 r-xp 00000000 03:0c 64593   /usr/sbin/gpm
///
/// Fields:
///   address  - start-end hex addresses of the mapping
///   perms    - rwxp/rwxs (read/write/execute, private/shared)
///   offset   - file offset (hex) the mapping starts from
///   dev      - device major:minor
///   inode    - inode number on the device
///   pathname - file path, or pseudo-path like [stack], [heap], [vdso]
fn parse_proc_maps(pid: i32) -> Vec<MemoryMapping> {
    let path = format!("/proc/{}/maps", pid);
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    parse_proc_maps_content(&content)
}

/// Parse the text content of a /proc/pid/maps file into memory mappings.
fn parse_proc_maps_content(content: &str) -> Vec<MemoryMapping> {
    let mut mappings = Vec::new();
    for line in content.lines() {
        if let Some(m) = parse_maps_line(line) {
            mappings.push(m);
        }
    }
    mappings
}

/// Parse a single line from /proc/pid/maps into a MemoryMapping.
fn parse_maps_line(line: &str) -> Option<MemoryMapping> {
    // Split into at most 6 fields: address, perms, offset, dev, inode, pathname
    let parts: Vec<&str> = line.splitn(6, char::is_whitespace).collect();
    if parts.len() < 5 {
        return None;
    }

    // Parse "start-end" hex address range
    let addr_range: Vec<&str> = parts[0].split('-').collect();
    if addr_range.len() != 2 {
        return None;
    }

    let start = u64::from_str_radix(addr_range[0], 16).ok()?;
    let end = u64::from_str_radix(addr_range[1], 16).ok()?;

    // perms field: "r-xp" — we only care about the execute bit
    let perms = parts[1];
    let executable = perms.contains('x');

    // offset field: hex offset into the file
    let offset = u64::from_str_radix(parts[2], 16).unwrap_or(0);

    // pathname field (6th): may be absent, a real path, or a pseudo-path like [stack]
    let path = if parts.len() >= 6 {
        let p = parts[5].trim();
        if p.is_empty() || p.starts_with('[') {
            None
        } else {
            Some(p.to_string())
        }
    } else {
        None
    };

    Some(MemoryMapping {
        start,
        end,
        executable,
        offset,
        path,
    })
}

/// Extract function symbols from an already-parsed ELF file, applying the given relocation offset.
fn extract_symbols_from_elf(
    elf_file: &elf::ElfBytes<elf::endian::AnyEndian>,
    relocation_offset: u64,
) -> Vec<Symbol> {
    let mut symbols = Vec::new();

    for section_name in &[".symtab", ".dynsym"] {
        let (sym_table, str_table) = match *section_name {
            ".symtab" => match elf_file.symbol_table() {
                Ok(Some(pair)) => pair,
                _ => continue,
            },
            ".dynsym" => match elf_file.dynamic_symbol_table() {
                Ok(Some(pair)) => pair,
                _ => continue,
            },
            _ => continue,
        };

        for sym in sym_table.iter() {
            if sym.st_symtype() != elf::abi::STT_FUNC {
                continue;
            }
            if sym.st_value == 0 {
                continue;
            }

            let name = match str_table.get(sym.st_name as usize) {
                Ok(n) => n.to_string(),
                Err(_) => continue,
            };

            let adjusted_start = sym.st_value.wrapping_add(relocation_offset);
            let adjusted_end = if sym.st_size > 0 {
                adjusted_start + sym.st_size
            } else {
                adjusted_start
            };

            symbols.push(Symbol {
                start: adjusted_start,
                end: adjusted_end,
                name,
            });
        }
    }

    symbols
}

/// Extract the GNU build ID from an ELF file, if present.
fn extract_build_id(elf_file: &elf::ElfBytes<elf::endian::AnyEndian>) -> Option<Vec<u8>> {
    let notes_shdr = elf_file
        .section_header_by_name(".note.gnu.build-id")
        .ok()
        .flatten()?;
    let notes = elf_file.section_data_as_notes(&notes_shdr).ok()?;
    for note in notes {
        if let elf::note::Note::GnuBuildId(build_id) = note {
            return Some(build_id.0.to_vec());
        }
    }
    None
}

/// Find a debug symbol file via GNU build ID.
///
/// Looks for files at /usr/lib/debug/.build-id/XX/YYYYYY...YY.debug
/// where XX is the first byte of the build ID (hex) and YY... is the rest.
fn find_debug_file_by_build_id(build_id: &[u8]) -> Option<String> {
    if build_id.len() < 2 {
        return None;
    }

    let hex: String = build_id.iter().map(|b| format!("{:02x}", b)).collect();
    let (prefix, rest) = hex.split_at(2);
    let path = format!("/usr/lib/debug/.build-id/{}/{}.debug", prefix, rest);

    if std::path::Path::new(&path).exists() {
        Some(path)
    } else {
        None
    }
}

/// Parse an ELF file and extract symbols, adjusted for the load address.
/// Also attempts to load additional symbols from a debug file found via GNU build ID.
fn parse_elf_symbols(file_path: &str, mappings: &[MemoryMapping]) -> Vec<Symbol> {
    let data = match fs::read(file_path) {
        Ok(d) => d,
        Err(_) => return Vec::new(),
    };

    let elf_file = match elf::ElfBytes::<elf::endian::AnyEndian>::minimal_parse(&data) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };

    // Find the base load address: the lowest vaddr of a PT_LOAD segment
    let elf_base_vaddr = elf_file
        .segments()
        .map(|segs| {
            segs.iter()
                .filter(|seg| seg.p_type == elf::abi::PT_LOAD)
                .map(|seg| seg.p_vaddr)
                .min()
                .unwrap_or(0)
        })
        .unwrap_or(0);

    // Find all mappings for this file and determine the runtime base address
    let file_mappings: Vec<&MemoryMapping> = mappings
        .iter()
        .filter(|m| m.path.as_deref() == Some(file_path))
        .collect();

    if file_mappings.is_empty() {
        return Vec::new();
    }

    // The runtime base is the mapping start minus its file offset, for the first mapping
    let first_mapping = file_mappings.iter().min_by_key(|m| m.start).unwrap();
    let runtime_base = first_mapping.start - first_mapping.offset;
    let relocation_offset = runtime_base.wrapping_sub(elf_base_vaddr);

    let mut symbols = extract_symbols_from_elf(&elf_file, relocation_offset);

    // Find the .text section bounds (relocated) for zero-size symbol inference
    let text_bounds = elf_file
        .section_header_by_name(".text")
        .ok()
        .flatten()
        .map(|shdr| {
            let start = shdr.sh_addr.wrapping_add(relocation_offset);
            (start, start + shdr.sh_size)
        });

    // Try to find additional symbols via GNU build ID
    if let Some(build_id) = extract_build_id(&elf_file) {
        if let Some(debug_path) = find_debug_file_by_build_id(&build_id) {
            if let Ok(debug_data) = fs::read(&debug_path) {
                if let Ok(debug_elf) =
                    elf::ElfBytes::<elf::endian::AnyEndian>::minimal_parse(&debug_data)
                {
                    let debug_symbols = extract_symbols_from_elf(&debug_elf, relocation_offset);
                    symbols.extend(debug_symbols);
                }
            }
        }
    }

    // Sort by start address and infer sizes for zero-size symbols in .text
    symbols.sort_by_key(|s| s.start);
    if let Some((text_start, text_end)) = text_bounds {
        for i in 0..symbols.len() {
            if symbols[i].end == symbols[i].start
                && symbols[i].start >= text_start
                && symbols[i].start < text_end
            {
                let inferred_end = if i + 1 < symbols.len() {
                    symbols[i + 1].start.min(text_end)
                } else {
                    text_end
                };
                symbols[i].end = inferred_end;
            }
        }
    }

    symbols
}

/// Parse a perf map file (/tmp/perf-$pid.map).
///
/// These files are written by JIT compilers (e.g. V8, JVM) to expose symbol
/// information for JIT-compiled code to profiling tools. Each line has the format:
///
///   <start_address> <size> <symbol_name>
///   7f4a0c001000 3e8 MyCompiledFunction
///
/// Fields (space-separated):
///   start_address - hex start address of the code region (no 0x prefix)
///   size          - hex size in bytes of the code region (no 0x prefix)
///   symbol_name   - human-readable name (may contain spaces)
fn parse_perf_map(pid: i32) -> Vec<Symbol> {
    let path = format!("/tmp/perf-{}.map", pid);
    let file = match fs::File::open(&path) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };

    let reader = BufReader::new(file);
    let mut symbols = Vec::new();

    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => continue,
        };

        if let Some(sym) = parse_perf_map_line(&line) {
            symbols.push(sym);
        }
    }

    symbols
}

/// Parse a single line from a perf map file into a Symbol.
fn parse_perf_map_line(line: &str) -> Option<Symbol> {
    // Format: "%lx %x %s\n" -> addr size name
    let parts: Vec<&str> = line.splitn(3, ' ').collect();
    if parts.len() != 3 {
        return None;
    }

    let addr = u64::from_str_radix(parts[0], 16).ok()?;
    let size = u64::from_str_radix(parts[1], 16).ok()?;
    let name = parts[2].to_string();

    Some(Symbol {
        start: addr,
        end: addr + size,
        name,
    })
}

/// Build a complete symbol table for a process
fn build_symbol_table(pid: i32) -> SymbolTable {
    let mut table = SymbolTable::new();

    let mappings_vec = parse_proc_maps(pid);
    for m in &mappings_vec {
        table.mappings.insert(m.start, m.clone());
    }

    // Collect unique ELF file paths from mappings
    let elf_paths: Vec<String> = mappings_vec
        .iter()
        .filter_map(|m| m.path.clone())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();

    for path in &elf_paths {
        let syms = parse_elf_symbols(path, &mappings_vec);
        for sym in syms {
            table.symbols.insert(sym.start, sym);
        }
    }

    // Also load perf map
    let perf_syms = parse_perf_map(pid);
    for sym in perf_syms {
        table.symbols.insert(sym.start, sym);
    }

    table
}

/// Read a u64 from the target process memory using ptrace PEEKDATA
fn read_memory(pid: i32, addr: u64) -> Option<u64> {
    let pid = Pid::from_raw(pid);
    let addr = addr as *mut std::ffi::c_void;
    match ptrace::read(pid, addr) {
        Ok(val) => Some(val as u64),
        Err(_) => None,
    }
}

/// Walk the stack of a stopped process using RBP pointer chasing
fn walk_stack(pid: i32, symbol_table: &SymbolTable) -> Vec<u64> {
    let regs = match ptrace::getregs(Pid::from_raw(pid)) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };

    let mut stack = vec![regs.rip];
    let mut rbp = regs.rbp;
    let mut rsp = regs.rsp;

    // Limit stack depth to avoid infinite loops
    let max_depth = 512;

    // Find the stack mapping from the initial RBP — all frame pointers must stay in it
    let stack_mapping = match symbol_table.find_mapping(rbp) {
        Some(m) => m,
        None => return stack,
    };
    let stack_start = stack_mapping.start;
    let stack_end = stack_mapping.end;

    for _ in 0..max_depth {
        if rbp == 0 {
            break;
        }

        // RBP must be above RSP (stack grows downward, so higher addresses are "up")
        if rbp < rsp {
            break;
        }

        // RBP must be within the stack mapping
        if rbp < stack_start || rbp >= stack_end {
            break;
        }

        // Read the return address (at rbp + 8)
        let return_addr = match read_memory(pid, rbp + 8) {
            Some(addr) => addr,
            None => break,
        };

        // The return address must point to an executable region
        if return_addr == 0 || !symbol_table.is_executable(return_addr) {
            break;
        }

        stack.push(return_addr);

        // Read the next RBP (saved frame pointer at *rbp)
        let next_rbp = match read_memory(pid, rbp) {
            Some(addr) => addr,
            None => break,
        };

        // Next RBP must be strictly greater than current RBP (stack grows down)
        if next_rbp <= rbp {
            break;
        }

        rsp = rbp;
        rbp = next_rbp;
    }

    stack
}

/// Get all thread IDs for a process
fn get_thread_ids(pid: i32) -> Vec<i32> {
    let path = format!("/proc/{}/task", pid);
    let entries = match fs::read_dir(&path) {
        Ok(e) => e,
        Err(_) => return vec![pid],
    };

    let mut tids = Vec::new();
    for entry in entries {
        if let Ok(entry) = entry {
            if let Ok(tid) = entry.file_name().to_string_lossy().parse::<i32>() {
                tids.push(tid);
            }
        }
    }

    if tids.is_empty() { vec![pid] } else { tids }
}

/// Sample all attached tracees once, stopping each to walk its stack.
/// Returns `true` if any targets remain alive.
fn sample_once(
    attached: &mut Vec<i32>,
    tid_to_pid: &HashMap<i32, i32>,
    symbol_tables: &HashMap<i32, SymbolTable>,
    stack_counts: &mut HashMap<Vec<u64>, u64>,
    shutdown: &AtomicBool,
) -> bool {
    let mut exited: Vec<i32> = Vec::new();

    for &tid in attached.iter() {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }

        let pid_nix = Pid::from_raw(tid);

        // Use PTRACE_INTERRUPT to stop the tracee (no signal involved)
        if ptrace::interrupt(pid_nix).is_err() {
            exited.push(tid);
            continue;
        }

        // Wait for it to actually stop (non-blocking poll to stay responsive to signals)
        let stopped = loop {
            if shutdown.load(Ordering::Relaxed) {
                // Try to clean up: non-blocking check if it stopped
                match waitpid(pid_nix, Some(WaitPidFlag::WSTOPPED | WaitPidFlag::WNOHANG)) {
                    Ok(WaitStatus::PtraceEvent(_, _, _)) | Ok(WaitStatus::Stopped(_, _)) => {
                        let _ = ptrace::cont(pid_nix, None);
                    }
                    _ => {}
                }
                break false;
            }
            match waitpid(pid_nix, Some(WaitPidFlag::WSTOPPED | WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::PtraceEvent(_, _, _)) | Ok(WaitStatus::Stopped(_, _)) => {
                    break true;
                }
                Ok(WaitStatus::Exited(_, _)) | Ok(WaitStatus::Signaled(_, _, _)) => {
                    exited.push(tid);
                    break false;
                }
                Ok(WaitStatus::StillAlive) => {
                    // Not stopped yet, brief yield then retry
                    thread::sleep(Duration::from_micros(100));
                    continue;
                }
                Ok(_) => break false,
                Err(_) => {
                    exited.push(tid);
                    break false;
                }
            }
        };

        if !stopped {
            continue;
        }

        // Get the symbol table for this TID's owning PID
        let owning_pid = tid_to_pid.get(&tid).copied().unwrap_or(tid);
        let symbol_table = match symbol_tables.get(&owning_pid) {
            Some(st) => st,
            None => {
                let _ = ptrace::cont(pid_nix, None);
                continue;
            }
        };

        // Walk the stack
        let stack_addrs = walk_stack(tid, symbol_table);

        if !stack_addrs.is_empty() {
            *stack_counts.entry(stack_addrs).or_insert(0) += 1;
        }

        // Resume the process
        let _ = ptrace::cont(pid_nix, None);
    }

    // Remove exited processes from attached list
    for &tid in &exited {
        attached.retain(|&t| t != tid);
    }

    !attached.is_empty()
}

/// Resolve sampled address stacks to symbol names and produce folded stack output.
fn resolve_stacks(
    stack_counts: &HashMap<Vec<u64>, u64>,
    symbol_tables: &HashMap<i32, SymbolTable>,
) -> Vec<u8> {
    let mut name_cache: HashMap<u64, String> = HashMap::new();
    let mut raw_output = Vec::new();
    for (stack_addrs, count) in stack_counts {
        for &addr in stack_addrs.iter() {
            if !name_cache.contains_key(&addr) {
                let mut resolved = None;
                for st in symbol_tables.values() {
                    let name = st.resolve(addr);
                    if !name.starts_with("0x") {
                        resolved = Some(name);
                        break;
                    }
                }
                let name = resolved.unwrap_or_else(|| format!("0x{:x}", addr));
                name_cache.insert(addr, name);
            }
        }
        let line: String = stack_addrs
            .iter()
            .rev()
            .map(|addr| name_cache[addr].as_str())
            .collect::<Vec<_>>()
            .join(";");
        writeln!(raw_output, "{} {}", line, count).unwrap();
    }
    raw_output
}

fn main() {
    let args = Args::parse();

    if args.frequency == 0 {
        eprintln!("Error: frequency must be greater than 0");
        std::process::exit(1);
    }

    let sleep_duration = Duration::from_micros(1_000_000 / args.frequency as u64);

    // Set up signal handling for graceful shutdown
    let shutdown = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&shutdown))
        .expect("Failed to register SIGINT handler");
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&shutdown))
        .expect("Failed to register SIGTERM handler");

    // Determine which TIDs to trace
    let mut targets: Vec<i32> = Vec::new();
    for &pid in &args.pids {
        if args.threads {
            targets.extend(get_thread_ids(pid));
        } else {
            targets.push(pid);
        }
    }

    if targets.is_empty() {
        eprintln!("Error: no targets to profile");
        std::process::exit(1);
    }

    // Attach to all targets using PTRACE_SEIZE (does not auto-stop the tracee)
    let mut attached: Vec<i32> = Vec::new();
    for &tid in &targets {
        let pid = Pid::from_raw(tid);
        match ptrace::seize(pid, ptrace::Options::empty()) {
            Ok(_) => {
                attached.push(tid);
            }
            Err(e) => {
                eprintln!("Warning: failed to attach to {}: {}", tid, e);
            }
        }
    }

    if attached.is_empty() {
        eprintln!("Error: could not attach to any targets");
        std::process::exit(1);
    }

    // Build symbol tables for each unique PID
    let mut symbol_tables: HashMap<i32, SymbolTable> = HashMap::new();
    for &pid in &args.pids {
        symbol_tables.insert(pid, build_symbol_table(pid));
    }

    // Map TIDs to their owning PID for symbol resolution
    let tid_to_pid: HashMap<i32, i32> = attached
        .iter()
        .map(|&tid| {
            let owning_pid = args.pids.iter().find(|&&pid| {
                if tid == pid {
                    return true;
                }
                let tids = get_thread_ids(pid);
                tids.contains(&tid)
            });
            (tid, *owning_pid.unwrap_or(&tid))
        })
        .collect();

    // Collect samples
    let mut stack_counts: HashMap<Vec<u64>, u64> = HashMap::new();

    eprintln!(
        "Profiling {} target(s) at {}Hz. Press Ctrl+C to stop.",
        attached.len(),
        args.frequency
    );

    while !shutdown.load(Ordering::Relaxed) {
        thread::sleep(sleep_duration);

        if shutdown.load(Ordering::Relaxed) {
            break;
        }

        if !sample_once(
            &mut attached,
            &tid_to_pid,
            &symbol_tables,
            &mut stack_counts,
            &shutdown,
        ) {
            break;
        }
    }

    // Detach from all remaining targets
    for &tid in &attached {
        let pid_nix = Pid::from_raw(tid);
        let _ = ptrace::interrupt(pid_nix);
        let _ = waitpid(pid_nix, Some(WaitPidFlag::WSTOPPED));
        let _ = ptrace::detach(pid_nix, None);
    }

    let total_samples: u64 = stack_counts.values().sum();
    eprintln!(
        "Collected {} samples ({} unique stacks)",
        total_samples,
        stack_counts.len()
    );

    let raw_output = resolve_stacks(&stack_counts, &symbol_tables);

    // Write output
    match args.format {
        OutputFormat::Raw => {
            write_output(&args.output, &raw_output);
        }
        OutputFormat::Flamegraph => {
            let output_path = args
                .output
                .or_else(|| Some(PathBuf::from("flamegraph.svg")));
            let mut flamegraph_opts = inferno::flamegraph::Options::default();
            let mut svg_data = Vec::new();
            if let Err(e) = inferno::flamegraph::from_reader(
                &mut flamegraph_opts,
                &raw_output[..],
                &mut svg_data,
            ) {
                eprintln!("Error generating flamegraph: {}", e);
                // Fall back to raw output
                write_output(&output_path, &raw_output);
                return;
            }
            write_output(&output_path, &svg_data);
        }
    }
}

fn write_output(path: &Option<PathBuf>, data: &[u8]) {
    match path {
        Some(p) => {
            if let Err(e) = fs::write(p, data) {
                eprintln!("Error writing to {}: {}", p.display(), e);
                std::process::exit(1);
            }
        }
        None => {
            let stdout = io::stdout();
            let mut handle = stdout.lock();
            if let Err(e) = handle.write_all(data) {
                eprintln!("Error writing to stdout: {}", e);
                std::process::exit(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_maps_line_executable_with_path() {
        let line = "00400000-00452000 r-xp 00000000 08:02 173521      /usr/bin/dbus-daemon";
        let m = parse_maps_line(line).unwrap();
        assert_eq!(m.start, 0x00400000);
        assert_eq!(m.end, 0x00452000);
        assert!(m.executable);
        assert_eq!(m.offset, 0);
        assert_eq!(m.path.as_deref(), Some("/usr/bin/dbus-daemon"));
    }

    #[test]
    fn test_parse_maps_line_non_executable() {
        let line = "00e03000-00e24000 rw-p 00000000 00:00 0           ";
        let m = parse_maps_line(line).unwrap();
        assert_eq!(m.start, 0x00e03000);
        assert_eq!(m.end, 0x00e24000);
        assert!(!m.executable);
        assert_eq!(m.offset, 0);
        assert_eq!(m.path, None);
    }

    #[test]
    fn test_parse_maps_line_pseudo_path() {
        let line = "7fff6273b000-7fff6275c000 rw-p 00000000 00:00 0   [stack]";
        let m = parse_maps_line(line).unwrap();
        assert_eq!(m.start, 0x7fff6273b000);
        assert_eq!(m.end, 0x7fff6275c000);
        assert!(!m.executable);
        // [stack] should be treated as no path
        assert_eq!(m.path, None);
    }

    #[test]
    fn test_parse_maps_line_with_offset() {
        let line = "7f4a0c000000-7f4a0c021000 r-xp 00001000 08:02 12345  /usr/lib/libfoo.so";
        let m = parse_maps_line(line).unwrap();
        assert_eq!(m.offset, 0x1000);
        assert_eq!(m.path.as_deref(), Some("/usr/lib/libfoo.so"));
    }

    #[test]
    fn test_parse_maps_line_invalid() {
        assert!(parse_maps_line("").is_none());
        assert!(parse_maps_line("not a valid line").is_none());
        assert!(parse_maps_line("ZZZZ-YYYY r-xp 00000000 00:00 0").is_none());
    }

    #[test]
    fn test_parse_proc_maps_content_multiple_lines() {
        let content = "\
00400000-00452000 r-xp 00000000 08:02 173521      /usr/bin/dbus-daemon
00651000-00652000 rw-p 00051000 08:02 173521      /usr/bin/dbus-daemon
7fff6273b000-7fff6275c000 rw-p 00000000 00:00 0   [stack]
";
        let mappings = parse_proc_maps_content(content);
        assert_eq!(mappings.len(), 3);
        assert!(mappings[0].executable);
        assert!(!mappings[1].executable);
        assert_eq!(mappings[1].offset, 0x51000);
        assert_eq!(mappings[2].path, None);
    }

    #[test]
    fn test_parse_perf_map_line_basic() {
        let line = "7f4a0c001000 3e8 MyCompiledFunction";
        let sym = parse_perf_map_line(line).unwrap();
        assert_eq!(sym.start, 0x7f4a0c001000);
        assert_eq!(sym.end, 0x7f4a0c001000 + 0x3e8);
        assert_eq!(sym.name, "MyCompiledFunction");
    }

    #[test]
    fn test_parse_perf_map_line_name_with_spaces() {
        let line = "dead0000 ff Function With Spaces";
        let sym = parse_perf_map_line(line).unwrap();
        assert_eq!(sym.start, 0xdead0000);
        assert_eq!(sym.end, 0xdead0000 + 0xff);
        assert_eq!(sym.name, "Function With Spaces");
    }

    #[test]
    fn test_parse_perf_map_line_invalid() {
        assert!(parse_perf_map_line("").is_none());
        assert!(parse_perf_map_line("not_hex size name").is_none());
        assert!(parse_perf_map_line("1234").is_none());
        assert!(parse_perf_map_line("1234 abcd").is_none());
    }

    #[test]
    fn test_symbol_table_resolve_hit() {
        let mut st = SymbolTable::new();
        st.symbols.insert(
            0x1000,
            Symbol {
                start: 0x1000,
                end: 0x1100,
                name: "foo".to_string(),
            },
        );
        assert_eq!(st.resolve(0x1000), "foo+0x0");
        assert_eq!(st.resolve(0x1050), "foo+0x50");
        assert_eq!(st.resolve(0x10ff), "foo+0xff");
    }

    #[test]
    fn test_symbol_table_resolve_miss() {
        let mut st = SymbolTable::new();
        st.symbols.insert(
            0x1000,
            Symbol {
                start: 0x1000,
                end: 0x1100,
                name: "foo".to_string(),
            },
        );
        // Past end of symbol
        assert_eq!(st.resolve(0x1100), "0x1100");
        // Before any symbol
        assert_eq!(st.resolve(0x0500), "0x500");
    }

    #[test]
    fn test_symbol_table_resolve_multiple_symbols() {
        let mut st = SymbolTable::new();
        st.symbols.insert(
            0x1000,
            Symbol {
                start: 0x1000,
                end: 0x1100,
                name: "foo".to_string(),
            },
        );
        st.symbols.insert(
            0x2000,
            Symbol {
                start: 0x2000,
                end: 0x2200,
                name: "bar".to_string(),
            },
        );
        assert_eq!(st.resolve(0x1050), "foo+0x50");
        assert_eq!(st.resolve(0x2100), "bar+0x100");
        // In the gap between symbols
        assert_eq!(st.resolve(0x1500), "0x1500");
    }

    #[test]
    fn test_symbol_table_is_executable() {
        let mut st = SymbolTable::new();
        st.mappings.insert(
            0x400000,
            MemoryMapping {
                start: 0x400000,
                end: 0x450000,
                executable: true,
                offset: 0,
                path: None,
            },
        );
        st.mappings.insert(
            0x600000,
            MemoryMapping {
                start: 0x600000,
                end: 0x610000,
                executable: false,
                offset: 0,
                path: None,
            },
        );

        assert!(st.is_executable(0x400000));
        assert!(st.is_executable(0x440000));
        assert!(!st.is_executable(0x450000)); // past end
        assert!(!st.is_executable(0x600000)); // not executable
        assert!(!st.is_executable(0x100000)); // unmapped
    }

    #[test]
    fn test_symbol_table_find_mapping() {
        let mut st = SymbolTable::new();
        st.mappings.insert(
            0x400000,
            MemoryMapping {
                start: 0x400000,
                end: 0x450000,
                executable: true,
                offset: 0,
                path: Some("/bin/test".to_string()),
            },
        );

        assert!(st.find_mapping(0x400000).is_some());
        assert!(st.find_mapping(0x440000).is_some());
        assert!(st.find_mapping(0x450000).is_none()); // end is exclusive
        assert!(st.find_mapping(0x300000).is_none()); // before
    }

    #[test]
    fn test_symbol_table_find_mapping_gap() {
        let mut st = SymbolTable::new();
        st.mappings.insert(
            0x1000,
            MemoryMapping {
                start: 0x1000,
                end: 0x2000,
                executable: true,
                offset: 0,
                path: None,
            },
        );
        st.mappings.insert(
            0x5000,
            MemoryMapping {
                start: 0x5000,
                end: 0x6000,
                executable: true,
                offset: 0,
                path: None,
            },
        );

        // In the gap between mappings
        assert!(st.find_mapping(0x3000).is_none());
    }

    #[test]
    fn test_symbol_table_resolve_falls_back_to_file() {
        let mut st = SymbolTable::new();
        st.mappings.insert(
            0x400000,
            MemoryMapping {
                start: 0x400000,
                end: 0x500000,
                executable: true,
                offset: 0x1000,
                path: Some("/usr/bin/python3.14".to_string()),
            },
        );
        // No symbols — should fall back to [file+offset]
        let result = st.resolve(0x420000);
        assert_eq!(result, "[/usr/bin/python3.14+0x21000]");
    }

    #[test]
    fn test_symbol_table_resolve_unmapped_address() {
        let st = SymbolTable::new();
        // No mappings, no symbols — raw hex
        assert_eq!(st.resolve(0xdeadbeef), "0xdeadbeef");
    }
}

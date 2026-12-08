use std::collections::HashMap;
use std::ffi::{OsString, c_void};
use std::fmt::Debug;
use std::fs::File;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::AsRawHandle as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use std::{ptr, slice};

use anyhow::{Context, Result, bail};
use tracing::{error, warn};
use windows::Win32::Foundation::{
    E_INVALIDARG, ERROR_INCORRECT_SIZE, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_FILES, FILETIME, FreeLibrary, HANDLE,
    HMODULE, HWND, LPARAM, MAX_PATH, WAIT_EVENT, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, WPARAM,
};
use windows::Win32::Security::{TOKEN_ACCESS_MASK, TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE};
use windows::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GetModuleFileNameW, GetModuleHandleExW, GetProcAddress,
    LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::System::ProcessStatus::K32GetMappedFileNameW;
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateRemoteThread, EXTENDED_STARTUPINFO_PRESENT,
    GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, GetProcessId, GetProcessTimes, INFINITE,
    LPPROC_THREAD_ATTRIBUTE_LIST, LPTHREAD_START_ROUTINE, OpenProcess, OpenProcessToken, PEB, PROCESS_ACCESS_RIGHTS,
    PROCESS_BASIC_INFORMATION, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, PROCESS_NAME_WIN32, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE, QueryFullProcessImageNameW, STARTUPINFOEXW, STARTUPINFOW, STARTUPINFOW_FLAGS, TerminateProcess,
    WaitForSingleObject,
};
use windows::Win32::UI::Shell::{
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, PostThreadMessageW, SHOW_WINDOW_CMD,
};
use windows::core::{BOOL, PCWSTR};

use crate::Error;
use crate::handle::{Handle, HandleWrapper};
use crate::security::attributes::SecurityAttributes;
use crate::security::privilege::{self, ScopedPrivileges};
use crate::thread::Thread;
use crate::token::Token;
use crate::undoc::{
    NtQueryInformationProcess, ProcessBasicInformation, ProcessImageFileMapping, ProcessImageInformation,
    RTL_USER_PROCESS_PARAMETERS, SECTION_IMAGE_INFORMATION,
};
use crate::utils::{Allocation, AnsiString, ComContext, CommandLine, WideString, u32size_of};

#[derive(Debug)]
pub struct Process {
    // Handle is closed with RAII wrapper.
    pub handle: Handle,
}

impl From<Handle> for Process {
    fn from(handle: Handle) -> Self {
        Self { handle }
    }
}

impl Process {
    pub fn get_by_pid(pid: u32, desired_access: PROCESS_ACCESS_RIGHTS) -> Result<Self> {
        // SAFETY: FFI call with no outstanding precondition.
        let handle = unsafe { OpenProcess(desired_access, false, pid) }?;

        // SAFETY: The handle is owned by us, we opened the process above.
        let handle = unsafe { Handle::new_owned(handle)? };

        Ok(Self { handle })
    }

    pub fn exe_path(&self) -> Result<PathBuf> {
        query_image_path(|buffer, length| {
            // SAFETY: `query_image_path` passes a writable buffer of exactly `*length` UTF-16 units.
            unsafe {
                QueryFullProcessImageNameW(
                    self.handle.raw(),
                    PROCESS_NAME_WIN32,
                    windows::core::PWSTR(buffer.as_mut_ptr()),
                    length,
                )
            }
        })
    }

    /// Returns the main image's transfer address and a candidate native path for it.
    ///
    /// The address comes from `ProcessImageInformation`, which reports the kernel image
    /// section rather than the target-controlled PEB or loader module list.
    /// The path identifies the file currently mapped at that address.
    /// Callers must confirm the opened candidate with [`Process::verify_image_file_mapping`].
    pub fn main_image_mapped_path(&self) -> Result<(usize, PathBuf)> {
        let mut image = SECTION_IMAGE_INFORMATION::default();

        // SAFETY: `image` is a writable buffer with the exact native structure size.
        unsafe {
            NtQueryInformationProcess(
                self.handle.raw(),
                ProcessImageInformation,
                (&raw mut image).cast(),
                u32size_of::<SECTION_IMAGE_INFORMATION>(),
                None,
            )
        }?;

        let image_address = image.TransferAddress as usize;
        if image_address == 0 {
            bail!(Error::NullPointer("SECTION_IMAGE_INFORMATION::TransferAddress"));
        }

        let mut capacity = MAX_PATH as usize;
        loop {
            let mut path = vec![0u16; capacity];
            // SAFETY: `image_address` is inside the kernel-reported main image section,
            // and `path` is a writable UTF-16 output buffer.
            let length = unsafe {
                K32GetMappedFileNameW(self.handle.raw(), image_address as *const c_void, path.as_mut_slice())
            };
            if length == 0 {
                bail!(Error::last_error());
            }
            if usize::try_from(length).expect("u32 fits in usize") < path.len() {
                path.truncate(length as usize);
                return Ok((image_address, OsString::from_wide(&path).into()));
            }
            capacity = capacity
                .checked_mul(2)
                .filter(|capacity| u16::try_from(*capacity).is_ok())
                .context("main image mapped path is too long")?;
        }
    }

    /// Verifies that `file` is the same kernel file object backing this process's main image.
    ///
    /// `ProcessImageFileMapping` compares section-object pointers, but does not attest the
    /// bytes originally mapped into the image section.
    /// The handle is an input despite `NtQueryInformationProcess`'s generic output-buffer
    /// signature, and must grant `SYNCHRONIZE | FILE_EXECUTE`.
    pub fn verify_image_file_mapping(&self, file: &File) -> Result<()> {
        let mut file_handle = HANDLE(file.as_raw_handle());

        // SAFETY: ProcessImageFileMapping reads one valid HANDLE-sized input value.
        unsafe {
            NtQueryInformationProcess(
                self.handle.raw(),
                ProcessImageFileMapping,
                (&raw mut file_handle).cast(),
                u32size_of::<HANDLE>(),
                None,
            )
        }?;

        Ok(())
    }

    pub fn inject_dll(&self, path: &Path) -> Result<()> {
        let path = WideString::from(path).0.expect("WideString::from failed");

        // SAFETY: Aligning a continuous `u16` vector to a continuous `u8` slice has no undefined data.
        let path_bytes = unsafe { path.align_to::<u8>().1 };

        let allocation = self.allocate(path_bytes.len())?;

        // SAFETY: Writing to a new allocation is safe, even in our process.
        // The allocation is at least as big as the data provided.
        unsafe { self.write_memory(path_bytes, allocation.address) }?;

        let load_library = Module::from_name("kernel32.dll")?.resolve_symbol("LoadLibraryW")?;

        let thread = self.create_thread(
            // SAFETY: `LoadLibraryW` fits the type. It takes one argument that is the name of the library.
            Some(unsafe {
                core::mem::transmute::<*const c_void, unsafe extern "system" fn(*mut c_void) -> u32>(load_library)
            }),
            Some(allocation.address),
        )?;

        thread.join(None)?;

        Ok(())
    }

    pub fn create_thread(
        &self,
        start_address: LPTHREAD_START_ROUTINE,
        parameter: Option<*const c_void>,
    ) -> Result<Thread> {
        let mut thread_id: u32 = 0;

        // SAFETY: We assume `start_address` points to a valid and executable memory address.
        let handle = unsafe {
            CreateRemoteThread(
                self.handle.raw(),
                None,
                0,
                start_address,
                parameter,
                0,
                Some(&mut thread_id),
            )?
        };

        // SAFETY: The handle is owned by us, we opened the resource above.
        let handle = unsafe { Handle::new_owned(handle) }?;

        Ok(Thread::from(handle))
    }

    pub fn allocate(&self, size: usize) -> Result<Allocation<'_>> {
        Allocation::try_new(self, size)
    }

    /// Writes a buffer to a process' memory.
    ///
    /// # Safety
    ///
    /// - [`address`, `address` + `data.len()`] should be accessible and writeable.
    /// - `address` should not be the currently executing code.
    pub unsafe fn write_memory(&self, data: &[u8], address: *mut c_void) -> Result<()> {
        // SAFETY: Based on the security requirements of the function, the span of `address` until `address + data.len()` should be valid and writeable.
        unsafe { WriteProcessMemory(self.handle.raw(), address, data.as_ptr().cast(), data.len(), None) }?;

        Ok(())
    }

    pub fn current_process() -> Self {
        // SAFETY: `GetCurrentProcess()` has no preconditions and always returns
        // a valid pseudo handle.
        let handle = unsafe { GetCurrentProcess() };

        // SAFETY: The handle returned by `GetCurrentProcess` is a pseudo handle.
        let handle = unsafe { Handle::new_pseudo_handle(handle) };

        Self { handle }
    }

    pub fn token(&self, desired_access: TOKEN_ACCESS_MASK) -> Result<Token> {
        let mut handle = HANDLE::default();

        // SAFETY: No preconditions. Returned handle will be closed with its RAII wrapper.
        unsafe { OpenProcessToken(self.handle.raw(), desired_access, &mut handle) }?;

        // SAFETY: We own the handle.
        let handle = unsafe { Handle::new_owned(handle)? };

        Ok(Token::from(handle))
    }

    pub fn creation_time(&self) -> Result<SystemTime> {
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();

        // SAFETY: All output pointers are valid for the duration of the call.
        unsafe { GetProcessTimes(self.handle.raw(), &mut creation, &mut exit, &mut kernel, &mut user) }?;

        const WINDOWS_TO_UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;
        const TICKS_PER_SECOND: u64 = 10_000_000;

        let ticks = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
        let seconds = ticks / TICKS_PER_SECOND;
        let unix_seconds = seconds
            .checked_sub(WINDOWS_TO_UNIX_EPOCH_SECONDS)
            .context("process creation time predates the Unix epoch")?;
        let nanos = u32::try_from((ticks % TICKS_PER_SECOND) * 100).expect("FILETIME subsecond value fits in u32");

        Ok(SystemTime::UNIX_EPOCH + Duration::new(unix_seconds, nanos))
    }

    pub fn wait(&self, timeout_ms: Option<u32>) -> Result<WAIT_EVENT> {
        // SAFETY: No preconditions.
        let status = unsafe { WaitForSingleObject(self.handle.raw(), timeout_ms.unwrap_or(INFINITE)) };

        match status {
            WAIT_FAILED => bail!(Error::last_error()),
            w => Ok(w),
        }
    }

    pub fn exit_code(&self) -> Result<u32> {
        let mut exit_code = 0u32;

        // SAFETY: No preconditions.
        unsafe { GetExitCodeProcess(self.handle.raw(), &mut exit_code) }?;

        Ok(exit_code)
    }

    pub fn process_id(&self) -> Result<u32> {
        // SAFETY: The process handle is valid for this call.
        let process_id = unsafe { GetProcessId(self.handle.raw()) };

        if process_id == 0 {
            bail!(Error::last_error());
        }

        Ok(process_id)
    }

    pub fn query_basic_information(&self) -> Result<PROCESS_BASIC_INFORMATION> {
        let mut basic_info = PROCESS_BASIC_INFORMATION::default();

        // SAFETY: No preconditions.
        unsafe {
            NtQueryInformationProcess(
                self.handle.raw(),
                ProcessBasicInformation,
                &mut basic_info as *mut _ as *mut _,
                u32size_of::<PROCESS_BASIC_INFORMATION>(),
                None,
            )
        }?;

        Ok(basic_info)
    }

    pub fn peb(&self) -> Result<Peb<'_>> {
        let basic_info = self.query_basic_information()?;

        Ok(Peb {
            process: self,
            address: basic_info.PebBaseAddress,
        })
    }

    /// Reads process memory at a specified address into a buffer.
    /// The buffer is not read.
    /// Returns the number of bytes read.
    ///
    /// # Safety
    ///
    /// - [`address`, `address + data.len()`] must be valid and readable.
    pub unsafe fn read_memory(&self, address: *const c_void, data: &mut [u8]) -> Result<usize> {
        let mut bytes_read = 0;

        // SAFETY: Based on the security requirements of the function, the span of `address` until `address + data.len()` should be valid and readable.
        unsafe {
            ReadProcessMemory(
                self.handle.raw(),
                address,
                data.as_mut_ptr().cast(),
                data.len(),
                Some(&mut bytes_read),
            )
        }?;

        Ok(bytes_read)
    }

    /// Reads a structure from process memory at a specified address.
    ///
    /// # Safety
    ///
    /// - `address` must point to a valid and correctly sized instance of the structure.
    pub unsafe fn read_struct<T: Sized>(&self, address: *const c_void) -> Result<T> {
        let mut buf = vec![0; size_of::<T>()];

        // SAFETY: Based on the security requirements of the function, the `address` should
        // point to a valid and correctly sized instance of `T`.
        let read = unsafe { self.read_memory(address, buf.as_mut_slice()) }?;

        if buf.len() == read {
            // SAFETY: We assume the buffer is a valid `T`.
            Ok(unsafe { buf.as_ptr().cast::<T>().read() })
        } else {
            bail!(Error::from_win32(ERROR_INCORRECT_SIZE))
        }
    }

    /// Reads a continuous array of a structure from process memory at a specified address.
    ///
    /// # Safety
    ///
    /// - `address` must point to a continuous array of valid and correctly sized instances of the structure.
    pub unsafe fn read_array<T: Sized>(&self, address: *const T, count: usize) -> Result<Vec<T>> {
        let mut buf = Vec::with_capacity(count);

        // SAFETY: The address is valid and the size is valid. We will never read this data.
        let data = unsafe { slice::from_raw_parts_mut(buf.as_mut_ptr(), buf.capacity()) };

        // SAFETY: Array is continuous in memory, so it is safe to cast to a continuous `u8` array.
        // However, we assume that the data will be alined as `Vec` wants.
        let data = unsafe { data.align_to_mut::<u8>().1 };

        // SAFETY: `read_memory` does not read `data`, so we can safely pass an uninitialized buffer.
        let read_bytes = unsafe { self.read_memory(address.cast(), data) }?;

        if count * size_of::<T>() == read_bytes {
            // SAFETY: Buffer can hold `count` items and was filled up to that point.
            unsafe { buf.set_len(count) };

            Ok(buf)
        } else {
            bail!(Error::from_win32(ERROR_INCORRECT_SIZE))
        }
    }

    /// Terminates the process and provides the exit code.
    pub fn terminate(&self, exit_code: u32) -> Result<()> {
        // SAFETY: FFI call with no outstanding preconditions.
        unsafe { TerminateProcess(self.handle.raw(), exit_code) }?;

        Ok(())
    }
}

impl HandleWrapper for Process {
    fn handle(&self) -> &Handle {
        &self.handle
    }
}

pub fn shell_execute(
    path: &Path,
    command_line: &str,
    working_directory: &Path,
    verb: &str,
    show_cmd: SHOW_WINDOW_CMD,
) -> Result<Process> {
    let path = WideString::from(path);
    let command_line = WideString::from(command_line);
    let working_directory = if working_directory.as_os_str().is_empty() {
        WideString::default()
    } else {
        WideString::from(working_directory)
    };
    let verb = WideString::from(verb);

    let mut exec_info = SHELLEXECUTEINFOW {
        cbSize: u32size_of::<SHELLEXECUTEINFOW>(),
        // UNTESTED: Launch errors must return without modal dialogs while UAC security prompts remain enabled.
        // Verify both on an interactive Windows desktop when changing these flags.
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpFile: path.as_pcwstr(),
        lpParameters: command_line.as_pcwstr(),
        lpDirectory: working_directory.as_pcwstr(),
        lpVerb: verb.as_pcwstr(),
        nShow: show_cmd.0,
        ..Default::default()
    };

    let _ctx = ComContext::try_new(COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)?;

    // SAFETY: Must be called with COM context initialized.
    unsafe { ShellExecuteExW(&mut exec_info) }?;

    // SAFETY: We are responsibles for closing the handle.
    let handle = unsafe { Handle::new_owned(exec_info.hProcess)? };

    Ok(Process::from(handle))
}

pub struct Peb<'a> {
    process: &'a Process,
    /// Although it is a pointer, it might not be in our process.
    address: *const PEB,
}

impl Peb<'_> {
    pub fn raw(&self) -> Result<PEB> {
        // SAFETY: We assume `address` points to a valid `PEB` in the target process.
        unsafe { self.process.read_struct::<PEB>(self.address.cast()) }
    }

    pub fn user_process_parameters(&self) -> Result<UserProcessParameters> {
        let raw_peb = self.raw()?;

        // SAFETY: We assume `raw_peb`'s `ProcessParameters` is valid.
        let raw_params = unsafe {
            self.process
                .read_struct::<RTL_USER_PROCESS_PARAMETERS>(raw_peb.ProcessParameters.cast())?
        };

        // SAFETY: We assume `raw_params.ImagePathName` is truthful and valid.
        let image_path_name = unsafe {
            self.process.read_array(
                raw_params.ImagePathName.Buffer.as_ptr(),
                raw_params.ImagePathName.Length as usize / size_of::<u16>(),
            )?
        };

        // SAFETY: We assume `raw_params.CommandLine` is truthful and valid.
        let command_line = unsafe {
            self.process.read_array(
                raw_params.CommandLine.Buffer.as_ptr(),
                raw_params.CommandLine.Length as usize / size_of::<u16>(),
            )?
        };

        // SAFETY: We assume `raw_params.DesktopInfo` is truthful and valid.
        let desktop = unsafe {
            self.process.read_array(
                raw_params.DesktopInfo.Buffer.as_ptr(),
                raw_params.DesktopInfo.Length as usize / size_of::<u16>(),
            )?
        };

        // SAFETY: We assume `raw_params.CurrentDirectory` is truthful and valid.
        let working_directory = unsafe {
            self.process.read_array(
                raw_params.CurrentDirectory.DosPath.Buffer.as_ptr(),
                raw_params.CurrentDirectory.DosPath.Length as usize / size_of::<u16>(),
            )?
        };

        Ok(UserProcessParameters {
            image_path_name: OsString::from_wide(&image_path_name).into(),
            command_line: CommandLine::from_command_line(&String::from_utf16(&command_line)?),
            desktop: String::from_utf16(&desktop)?,
            working_directory: OsString::from_wide(&working_directory).into(),
        })
    }
}

pub struct UserProcessParameters {
    pub image_path_name: PathBuf,
    pub command_line: CommandLine,
    pub desktop: String,
    pub working_directory: PathBuf,
}

#[derive(Debug, Default)]
pub struct StartupInfo {
    pub reserved: WideString,
    pub desktop: WideString,
    pub title: WideString,
    pub x: u32,
    pub y: u32,
    pub x_size: u32,
    pub y_size: u32,
    pub x_count_chars: u32,
    pub y_count_chars: u32,
    pub fill_attribute: u32,
    pub flags: STARTUPINFOW_FLAGS,
    pub show_window: u16,
    pub reserved2: Option<Vec<u8>>,
    pub std_input: HANDLE,
    pub std_output: HANDLE,
    pub std_error: HANDLE,
    pub attribute_list: Option<Option<LPPROC_THREAD_ATTRIBUTE_LIST>>,
}

impl StartupInfo {
    pub fn as_raw(&mut self) -> Result<STARTUPINFOEXW> {
        Ok(STARTUPINFOEXW {
            StartupInfo: STARTUPINFOW {
                cb: if self.attribute_list.is_some() {
                    u32size_of::<STARTUPINFOEXW>()
                } else {
                    u32size_of::<STARTUPINFOW>()
                },
                lpReserved: self.reserved.as_pwstr(),
                lpDesktop: self.desktop.as_pwstr(),
                lpTitle: self.title.as_pwstr(),
                dwX: self.x,
                dwY: self.y,
                dwXSize: self.x_size,
                dwYSize: self.y_size,
                dwXCountChars: self.x_count_chars,
                dwYCountChars: self.y_count_chars,
                dwFillAttribute: self.fill_attribute,
                dwFlags: self.flags,
                wShowWindow: self.show_window,
                cbReserved2: u16::try_from(self.reserved2.as_ref().map(|x| x.len()).unwrap_or(0))?,
                lpReserved2: self
                    .reserved2
                    .as_ref()
                    .map(|x| x.as_ptr().cast_mut())
                    .unwrap_or(ptr::null_mut()),
                hStdInput: self.std_input,
                hStdOutput: self.std_output,
                hStdError: self.std_error,
            },
            lpAttributeList: self.attribute_list.unwrap_or_default().unwrap_or_default(),
        })
    }
}

pub struct Module {
    handle: HMODULE,
}

impl Module {
    pub(crate) fn load_system(name: &str) -> windows::core::Result<Self> {
        let name = WideString::from(name);

        // SAFETY: The name is null terminated; loading is restricted to the system directory.
        let handle = unsafe { LoadLibraryExW(name.as_pcwstr(), None, LOAD_LIBRARY_SEARCH_SYSTEM32)? };

        Ok(Self { handle })
    }

    pub fn from_name(name: &str) -> windows::core::Result<Self> {
        let name = WideString::from(name);
        let mut handle = HMODULE::default();

        // SAFETY: No preconditions. Name is valid and null terminated.
        unsafe { GetModuleHandleExW(0, name.as_pcwstr(), &mut handle) }?;

        Ok(Self { handle })
    }

    pub fn from_ref<T>(address: &T) -> Result<Self> {
        let mut handle = HMODULE::default();

        // SAFETY: No preconditions.
        // Address can be passed as char pointer because of `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS` flag.
        unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                PCWSTR(address as *const _ as *const u16),
                &mut handle,
            )
        }?;

        Ok(Self { handle })
    }

    pub fn current() -> Result<Self> {
        static VAL: u8 = 0;
        Self::from_ref(&VAL)
    }

    pub fn file_name(&self) -> Result<PathBuf> {
        let mut buf = vec![0; MAX_PATH as usize];

        // SAFETY: No preconditions. `buf` is large enough and handle is valid.
        let size = unsafe { GetModuleFileNameW(Some(self.handle), &mut buf) } as usize;
        if size == 0 {
            bail!(Error::last_error());
        }

        buf.truncate(size);

        Ok(OsString::from_wide(&buf).into())
    }

    pub fn resolve_symbol(&self, symbol: &str) -> windows::core::Result<*const c_void> {
        let symbol = AnsiString::from(symbol);

        // SAFETY: No preconditions. Both handle and symbol are valid.
        match unsafe { GetProcAddress(self.handle, symbol.as_pcstr()) } {
            // This cast is intended. See also: https://github.com/rust-lang/rust-clippy/issues/12638
            Some(func) => Ok(func as *const c_void),
            None => Err(windows::core::Error::from_win32()),
        }
    }
}

impl Drop for Module {
    fn drop(&mut self) {
        // SAFETY: Each constructor acquires a reference to the module, which this object owns.
        let _ = unsafe { FreeLibrary(self.handle) };
    }
}

#[derive(Debug)]
pub struct ProcessInformation {
    pub process: Process,
    pub thread: Thread,
    pub process_id: u32,
    pub thread_id: u32,
}

pub struct ProcessEntry32Iterator {
    snapshot_handle: Handle,
    process_entry: PROCESSENTRY32W,
    first: bool,
}

impl ProcessEntry32Iterator {
    pub fn new() -> Result<Self> {
        // SAFETY: `CreateToolhelp32Snapshot` call is always safe to call and returns a
        // valid handle on success.
        let raw_handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }?;

        // SAFETY: `Handle::new` is safe to call because the `raw_handle` is valid.
        let snapshot_handle = unsafe {
            Handle::new_owned(raw_handle).expect("BUG: handle should be valid after CreateToolhelp32Snapshot call")
        };

        // SAFETY: It is safe to zero out the structure as it is a simple POD type.
        let mut process_entry: PROCESSENTRY32W = unsafe { core::mem::zeroed() };
        process_entry.dwSize = size_of::<PROCESSENTRY32W>()
            .try_into()
            .expect("BUG: PROCESSENTRY32W size always fits in u32");

        Ok(ProcessEntry32Iterator {
            snapshot_handle,
            process_entry,
            first: true,
        })
    }
}

impl Iterator for ProcessEntry32Iterator {
    type Item = ProcessEntry;

    fn next(&mut self) -> Option<Self::Item> {
        let result = if self.first {
            // SAFETY: `windows` library ensures that `snapshot` handle is correct on creation,
            // therefore it is safe to call Process32First.
            unsafe { Process32FirstW(self.snapshot_handle.raw(), &mut self.process_entry as *mut _) }
        } else {
            // SAFETY: `Process32Next` is safe to call because the `snapshot_handle` is valid while it
            // is owned by the iterator.
            unsafe { Process32NextW(self.snapshot_handle.raw(), &mut self.process_entry as *mut _) }
        };

        match result {
            Err(error) if error.code() == ERROR_NO_MORE_FILES.to_hresult() => None,
            Err(error) => {
                error!(%error, "Failed to iterate over processes");
                None
            }
            Ok(()) => {
                self.first = false;
                Some(ProcessEntry(self.process_entry))
            }
        }
    }
}

pub struct ProcessEntry(PROCESSENTRY32W);

impl ProcessEntry {
    pub fn process_id(&self) -> u32 {
        self.0.th32ProcessID
    }

    pub fn executable_name(&self) -> Result<String> {
        // NOTE: If for some reason szExeFile all 260 bytes filled and there is no null terminator,
        // then the executable name will be truncated.
        let exe_name_length = self
            .0
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .context("executable name null terminator not found")?;

        let name = String::from_utf16(&self.0.szExeFile[..exe_name_length])
            .context("invalid executable name UTF16 encoding")?;

        Ok(name)
    }
}

enum ProcessEnvironment {
    OsDefined(*const c_void),
    Custom(Vec<u16>),
}

impl ProcessEnvironment {
    fn as_mut_ptr(&self) -> Option<*const c_void> {
        match self {
            ProcessEnvironment::OsDefined(ptr) => Some(*ptr),
            ProcessEnvironment::Custom(vec) => Some(vec.as_ptr() as *const _),
        }
    }
}

impl Drop for ProcessEnvironment {
    fn drop(&mut self) {
        if let ProcessEnvironment::OsDefined(block) = self {
            // SAFETY: `ProcessEnvironment` is a private enum, and we ensured that `block` will only
            // ever hold pointers returned by `CreateEnvironmentBlock` in the current module.
            unsafe {
                if !block.is_null()
                    && let Err(error) = DestroyEnvironmentBlock(*block)
                {
                    warn!(%error, "Failed to destroy environment block");
                }
            };
        }
    }
}

// Goal is to wrap `CreateProcessAsUserW`, which has a lot of arguments.
#[expect(clippy::too_many_arguments)]
pub fn create_process_as_user(
    token: Option<&Token>,
    application_name: Option<&Path>,
    command_line: Option<&CommandLine>,
    process_attributes: Option<&SecurityAttributes>,
    thread_attributes: Option<&SecurityAttributes>,
    inherit_handles: bool,
    creation_flags: PROCESS_CREATION_FLAGS,
    environment: Option<&HashMap<String, String>>,
    current_directory: Option<&Path>,
    startup_info: &mut StartupInfo,
) -> Result<ProcessInformation> {
    let application_name = application_name.map(WideString::from).unwrap_or_default();
    let current_directory = current_directory.map(WideString::from).unwrap_or_default();

    let environment = if let Some(env) = environment {
        ProcessEnvironment::Custom(serialize_environment(env)?)
    } else {
        let mut environment: *mut c_void = ptr::null_mut();

        if let Some(token) = token {
            // SAFETY: As per `CreateEnvironmentBlock` documentation: We must specify
            // `CREATE_UNICODE_ENVIRONMENT` and call `DestroyEnvironmentBlock` after
            // `CreateProcessAsUser` call.
            // - `CREATE_UNICODE_ENVIRONMENT` is always set unconditionally.
            // - `DestroyEnvironmentBlock` is called in the `ProcessEnvironment` destructor.
            //
            // Therefore, all preconditions are met to safely call `CreateEnvironmentBlock`.
            unsafe { CreateEnvironmentBlock(&mut environment, Some(token.handle().raw()), false) }?;
        }

        ProcessEnvironment::OsDefined(environment.cast_const())
    };

    let mut command_line = command_line
        .map(CommandLine::to_command_line)
        .map(WideString::from)
        .unwrap_or_default();

    let mut creation_flags = creation_flags | CREATE_UNICODE_ENVIRONMENT;
    if startup_info.attribute_list.is_some() {
        creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
    }

    let mut raw_process_information = PROCESS_INFORMATION::default();

    // SAFETY: FFI call with no outstanding precondition.
    unsafe {
        CreateProcessAsUserW(
            token.map(|x| x.handle().raw()),
            application_name.as_pcwstr(),
            Some(command_line.as_pwstr()),
            process_attributes.map(|x| x.as_ptr()),
            thread_attributes.map(|x| x.as_ptr()),
            inherit_handles,
            creation_flags,
            environment.as_mut_ptr(),
            current_directory.as_pcwstr(),
            &startup_info.as_raw()?.StartupInfo,
            &mut raw_process_information,
        )
    }?;

    // SAFETY: The handle is owned by us, we opened the resource above.
    let process = unsafe { Handle::new_owned(raw_process_information.hProcess).map(Process::from)? };

    // SAFETY: The handle is owned by us, we opened the resource above.
    let thread = unsafe { Handle::new_owned(raw_process_information.hThread).map(Thread::from)? };

    Ok(ProcessInformation {
        process,
        thread,
        process_id: raw_process_information.dwProcessId,
        thread_id: raw_process_information.dwThreadId,
    })
}

fn serialize_environment(environment: &HashMap<String, String>) -> Result<Vec<u16>> {
    let mut serialized = Vec::new();

    for (k, v) in environment.iter() {
        if k.contains('=') {
            bail!(Error::from_hresult(E_INVALIDARG));
        }

        serialized.extend(k.encode_utf16());
        serialized.extend("=".encode_utf16());
        serialized.extend(v.encode_utf16());
        serialized.push(0);
    }

    serialized.push(0);

    Ok(serialized)
}

/// Starts new process in the specified session. Note that this function requires the current
/// process to have `SYSTEM`-level permissions. Use with caution.
#[expect(clippy::too_many_arguments)]
pub fn create_process_in_session(
    session_id: u32,
    application_name: Option<&Path>,
    command_line: Option<&CommandLine>,
    process_attributes: Option<&SecurityAttributes>,
    thread_attributes: Option<&SecurityAttributes>,
    inherit_handles: bool,
    creation_flags: PROCESS_CREATION_FLAGS,
    environment: Option<&HashMap<String, String>>,
    current_directory: Option<&Path>,
    startup_info: &mut StartupInfo,
) -> Result<ProcessInformation> {
    let mut current_process_token = Process::current_process().token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;

    // (needs investigation) Setting all of these at once fails and crashes the process.
    // In `wayk-agent` project they are set one by one.
    let mut _priv_tcb = ScopedPrivileges::enter(&mut current_process_token, &[privilege::SE_TCB_NAME])?;
    let mut _priv_primary = ScopedPrivileges::enter(_priv_tcb.token_mut(), &[privilege::SE_ASSIGNPRIMARYTOKEN_NAME])?;
    let _priv_quota = ScopedPrivileges::enter(_priv_primary.token_mut(), &[privilege::SE_INCREASE_QUOTA_NAME])?;

    let mut session_token = Token::for_session(session_id)?;

    session_token.set_session_id(session_id)?;
    session_token.set_ui_access(1)?;

    create_process_as_user(
        Some(&session_token),
        application_name,
        command_line,
        process_attributes,
        thread_attributes,
        inherit_handles,
        creation_flags,
        environment,
        current_directory,
        startup_info,
    )
}

pub fn is_process_running(process_name: &str) -> Result<bool> {
    is_process_running_impl(process_name, None)
}

pub fn is_process_running_in_session(process_name: &str, session_id: u32) -> Result<bool> {
    is_process_running_impl(process_name, Some(session_id))
}

fn is_process_running_impl(process_name: &str, session_id: Option<u32>) -> Result<bool> {
    for process in ProcessEntry32Iterator::new()? {
        if let Some(session_id) = session_id {
            let actual_session = match process_id_to_session(process.process_id()) {
                Ok(session) => session,
                Err(_) => {
                    continue;
                }
            };

            if session_id != actual_session {
                continue;
            }
        }

        if str::eq_ignore_ascii_case(process.executable_name()?.as_str(), process_name) {
            return Ok(true);
        }
    }

    Ok(false)
}

pub fn terminate_process_by_name(process_name: &str) -> Result<bool> {
    terminate_process_by_name_impl(process_name, None, None)
}

pub fn terminate_process_by_name_in_session(process_name: &str, session_id: u32) -> Result<bool> {
    terminate_process_by_name_impl(process_name, Some(session_id), None)
}

/// Terminates a process in the session and waits for its exit before returning success.
pub fn terminate_process_by_name_in_session_and_wait(
    process_name: &str,
    session_id: u32,
    timeout_ms: u32,
) -> Result<bool> {
    terminate_process_by_name_impl(process_name, Some(session_id), Some(timeout_ms))
}

fn terminate_process_by_name_impl(
    process_name: &str,
    session_id: Option<u32>,
    timeout_ms: Option<u32>,
) -> Result<bool> {
    for process in ProcessEntry32Iterator::new()? {
        if let Some(session_id) = session_id {
            let actual_session = match process_id_to_session(process.process_id()) {
                Ok(session) => session,
                Err(_) => {
                    continue;
                }
            };

            if session_id != actual_session {
                continue;
            }
        }

        if str::eq_ignore_ascii_case(process.executable_name()?.as_str(), process_name) {
            let rights = if timeout_ms.is_some() {
                PROCESS_TERMINATE | PROCESS_SYNCHRONIZE
            } else {
                PROCESS_TERMINATE
            };
            // SAFETY: OpenProcess has no outstanding preconditions and returns an owned handle on success.
            let process = unsafe { OpenProcess(rights, false, process.process_id()) };

            match process {
                Ok(process) => {
                    // SAFETY: OpenProcess returned a valid handle owned by the caller.
                    let process = unsafe { Handle::new_owned(process) }?;
                    // SAFETY: `OpenProcess` ensures that the handle is valid.
                    if let Err(error) = unsafe { TerminateProcess(process.raw(), 1) } {
                        if timeout_ms.is_some() {
                            // SAFETY: The handle has SYNCHRONIZE access when termination is awaited.
                            let wait = unsafe { WaitForSingleObject(process.raw(), 0) };
                            if termination_failure_is_complete(wait)? {
                                return Ok(true);
                            }
                            return Err(error.into());
                        }
                        warn!(process_name, session_id, %error, "TerminateProcess failed");
                        return Ok(false);
                    }

                    if let Some(timeout_ms) = timeout_ms {
                        // SAFETY: The handle is valid and was opened with SYNCHRONIZE.
                        let wait = unsafe { WaitForSingleObject(process.raw(), timeout_ms) };
                        if wait == WAIT_FAILED {
                            return Err(Error::last_error().into());
                        }
                        if wait != WAIT_OBJECT_0 {
                            bail!("process termination did not complete within {timeout_ms} ms");
                        }
                    }

                    return Ok(true);
                }
                Err(error) => {
                    if timeout_ms.is_some() {
                        return Err(error.into());
                    }
                    warn!(process_name, session_id, %error, "OpenProcess failed");
                    continue;
                }
            }
        }
    }

    Ok(false)
}

fn termination_failure_is_complete(wait: WAIT_EVENT) -> Result<bool> {
    match wait {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        WAIT_FAILED => Err(Error::last_error().into()),
        status => bail!("unexpected process wait status {:#X}", status.0),
    }
}

/// Runs a `QueryFullProcessImageNameW`-shaped `query` with a larger buffer each time it fails with `ERROR_INSUFFICIENT_BUFFER`.
///
/// `query` receives a buffer and `length`, set to the buffer's length in UTF-16 units.
/// On success it sets `length` to the number of units written, without the terminating nul.
/// Any other error, or a buffer that reached the longest possible path, ends the lookup with an error.
fn query_image_path(mut query: impl FnMut(&mut [u16], &mut u32) -> windows::core::Result<()>) -> Result<PathBuf> {
    // The longest path `QueryFullProcessImageNameW` can return, including the terminating nul.
    const MAX_IMAGE_PATH_UNITS: usize = 32_768;

    let mut path = vec![0u16; MAX_PATH as usize];

    loop {
        let mut length = u32::try_from(path.len())?;

        match query(&mut path, &mut length) {
            Ok(()) => {
                // On success `length` is the character count without the nul and never exceeds the buffer.
                let image = path
                    .get(..length as usize)
                    .context("image path length exceeds buffer")?;
                return Ok(OsString::from_wide(image).into());
            }
            Err(error) if error.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                if !(path.len() < MAX_IMAGE_PATH_UNITS) {
                    return Err(error).context("process image path exceeds the longest possible path");
                }

                path.resize((path.len() * 2).min(MAX_IMAGE_PATH_UNITS), 0);
            }
            Err(error) => return Err(error).context("query process image path"),
        }
    }
}

/// Get the Windows session ID for a given process ID.
pub fn process_id_to_session(pid: u32) -> Result<u32> {
    let mut session_id = 0;
    // SAFETY: `session_id` is always pointing to a valid memory location.
    unsafe { ProcessIdToSessionId(pid, &mut session_id as *mut _) }?;
    Ok(session_id)
}

/// Get the current Windows session ID.
pub fn get_current_session_id() -> Result<u32> {
    // SAFETY: FFI call with no outstanding preconditions.
    let process_id = unsafe { GetCurrentProcessId() };
    process_id_to_session(process_id)
}

struct EnumWindowsContext {
    expected_pid: u32,
    threads: Vec<u32>,
}

extern "system" fn windows_enum_func(hwnd: HWND, lparam: LPARAM) -> BOOL {
    // SAFETY: lparam.0 set to valid EnumWindowsContext memory by caller (Windows itself).
    let enum_ctx = unsafe { &mut *(lparam.0 as *mut EnumWindowsContext) };

    let mut pid: u32 = 0;
    // SAFETY: pid points to valid memory.
    unsafe {
        GetWindowThreadProcessId(hwnd, Some(&mut pid as *mut _));
    }
    if pid == 0 || pid != enum_ctx.expected_pid {
        // Continue enumeration.
        return true.into();
    }

    // SAFETY: FFI call with no outstanding preconditions.
    let thread_id = unsafe { GetWindowThreadProcessId(hwnd, None) };
    if thread_id == 0 {
        // Continue enumeration.
        return true.into();
    }

    enum_ctx.threads.push(thread_id);

    true.into()
}

/// Posts message with given WPARAM and LPARAM values to the specific
/// appication with provided `pid`.
pub fn post_message_for_pid(pid: u32, msg: u32, wparam: WPARAM, lparam: LPARAM) -> Result<()> {
    let mut windows_enum_ctx = EnumWindowsContext {
        expected_pid: pid,
        threads: Default::default(),
    };

    // SAFETY: EnumWindows is safe to call with valid callback function
    // and context. Lifetime of windows_enum_ctx is guaranteed to be valid
    // until EnumWindows returns.
    unsafe {
        // Enumerate all windows associated with the process.
        EnumWindows(
            Some(windows_enum_func),
            LPARAM(&mut windows_enum_ctx as *mut EnumWindowsContext as isize),
        )
    }?;

    if windows_enum_ctx.threads.is_empty() {
        return Err(windows::core::Error::from(windows::Win32::Foundation::ERROR_NOT_FOUND).into());
    }

    // Send message to all threads.
    windows_enum_ctx.threads.sort_unstable();
    windows_enum_ctx.threads.dedup();
    for thread in windows_enum_ctx.threads {
        // SAFETY: No outstanding preconditions.
        unsafe { PostThreadMessageW(thread, msg, wparam, lparam) }?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, MAX_PATH, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows::Win32::System::Threading::{PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE};

    use super::{Process, query_image_path, termination_failure_is_complete};

    const LOOKUP_TIMEOUT: Duration = Duration::from_secs(20);

    /// Runs `exe_path` off-thread so a regression to a never-ending lookup fails the test instead of hanging it.
    fn exe_path_within_timeout(process: Process) -> anyhow::Result<PathBuf> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(process.exe_path());
        });
        rx.recv_timeout(LOOKUP_TIMEOUT)
            .expect("exe_path did not return within the timeout")
    }

    fn open(child: &Child) -> Process {
        Process::get_by_pid(child.id(), PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE)
            .expect("open the child process")
    }

    // oracle: regression DGW-534
    #[test]
    #[cfg_attr(miri, ignore)]
    fn exe_path_of_exited_process_fails_instead_of_looping() {
        let mut child = Command::new("cmd.exe")
            .args(["/c", "exit", "0"])
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn short-lived process");
        let process = open(&child);
        child.wait().expect("wait for the process to exit");

        exe_path_within_timeout(process).expect_err("the process image path of an exited process is unavailable");
    }

    // oracle: regression DGW-534
    #[test]
    fn an_image_path_that_never_fits_ends_the_lookup_with_an_error() {
        let mut lengths = Vec::new();

        let result = query_image_path(|buffer, length| {
            // oracle: spec QueryFullProcessImageNameW §Parameters
            assert_eq!(buffer.len(), *length as usize, "the length passed is the buffer's");
            // Each buffer is larger than the last and none is past the bound, so the lookup ends.
            assert!(
                lengths.last().is_none_or(|&last| last < buffer.len()),
                "each retry offers a larger buffer: {lengths:?}"
            );
            // Twice the longest path leaves room for any growth step past it, and still catches a lookup with no upper bound.
            assert!(buffer.len() <= 2 * 32_768, "the lookup has no upper bound: {lengths:?}");
            lengths.push(buffer.len());
            // `from_hresult` builds the error `QueryFullProcessImageNameW` returns without reading the thread's error info, which miri can't do.
            Err(windows::core::Error::from_hresult(
                ERROR_INSUFFICIENT_BUFFER.to_hresult(),
            ))
        });

        result.expect_err("a path that never fits is an error");
        // A path can be 32,767 UTF-16 units long, so the last buffer must also hold the terminating nul.
        // oracle: spec Maximum Path Length Limitation §Maximum Path Length Limitation
        assert!(
            lengths.last().is_some_and(|&last| 32_768 <= last),
            "the last buffer holds the longest path: {lengths:?}"
        );
    }

    // oracle: regression DGW-534
    #[test]
    fn a_failure_other_than_a_short_buffer_ends_the_lookup_at_once() {
        let mut calls = 0;

        let result = query_image_path(|_, _| {
            calls += 1;
            Err(windows::core::Error::from_hresult(ERROR_ACCESS_DENIED.to_hresult()))
        });

        result.expect_err("a failed query is an error");
        assert_eq!(calls, 1);
    }

    // oracle: regression DGW-534
    #[test]
    #[cfg_attr(miri, ignore)]
    fn exe_path_returns_image_path_longer_than_max_path() {
        let system_root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let source = PathBuf::from(system_root).join(r"System32\PING.EXE");

        // `canonicalize` returns the verbatim (`\\?\`) form, which lifts the `MAX_PATH` limit.
        let root = std::fs::canonicalize(std::env::temp_dir())
            .expect("canonicalize the temp folder")
            .join(format!("exe-path-{}", std::process::id()));
        let _cleanup = RemoveTree(root.clone());

        let mut dir = root;
        for _ in 0..6 {
            dir.push("a".repeat(50));
        }
        std::fs::create_dir_all(&dir).expect("create deep folder");
        let image = dir.join("ping.exe");
        std::fs::copy(source, &image).expect("copy image into deep folder");
        assert!((MAX_PATH as usize) < image.as_os_str().len());

        let child = KillOnDrop(
            Command::new(&image)
                .args(["-n", "30", "127.0.0.1"])
                .stdout(Stdio::null())
                .spawn()
                .expect("spawn image with long path"),
        );

        let path = exe_path_within_timeout(open(&child.0)).expect("query long image path");

        assert!((MAX_PATH as usize) < path.as_os_str().len());
        assert_eq!(
            std::fs::canonicalize(&path).expect("canonicalize returned path"),
            std::fs::canonicalize(&image).expect("canonicalize created image"),
        );

        /// Removes a folder tree when dropped, so a failing test leaves nothing behind.
        struct RemoveTree(PathBuf);

        impl Drop for RemoveTree {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        /// Kills and reaps a child when dropped, so its image no longer holds the folder open.
        struct KillOnDrop(Child);

        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    /// TerminateProcess may lose a race with normal process exit; a signaled process handle means termination is done.
    // oracle: spec TerminateProcess §Remarks
    #[test]
    fn already_signaled_process_is_treated_as_terminated() {
        assert!(termination_failure_is_complete(WAIT_OBJECT_0).expect("read process state"));
    }

    // oracle: spec WaitForSingleObject §Return value
    #[test]
    fn running_process_is_not_treated_as_terminated() {
        assert!(!termination_failure_is_complete(WAIT_TIMEOUT).expect("read process state"));
    }
}

"""Windows Job Object wrapper for hard process-tree and memory enforcement.

Uses ctypes against kernel32.dll to enforce:
- JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (kernel kills entire tree when handle closes)
- JOB_OBJECT_LIMIT_ACTIVE_PROCESS (ActiveProcessLimit = 1, blocks spawning children)
- JOB_OBJECT_LIMIT_PROCESS_MEMORY & JOB_OBJECT_LIMIT_JOB_MEMORY (hard RAM cap)
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9

JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

PROCESS_SET_QUOTA = 0x0100
PROCESS_TERMINATE = 0x0001


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class JobObjectError(OSError):
    """Raised when a Windows Job Object API call fails."""


def _get_kernel32() -> ctypes.WinDLL:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE

    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL

    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE

    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

    kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateJobObject.restype = wintypes.BOOL

    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    return kernel32


class WindowsJobObject:
    """RAII wrapper around a Windows Job Object handle."""

    def __init__(
        self,
        *,
        memory_limit_bytes: int,
        active_process_limit: int = 1,
        kill_on_close: bool = True,
    ) -> None:
        self._handle: int | None = None
        self._kernel32: ctypes.WinDLL | None = None
        if sys.platform != "win32":  # pragma: no cover - Windows-only feature
            return

        kernel32 = _get_kernel32()
        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            err = ctypes.get_last_error()
            raise JobObjectError(err, f"CreateJobObjectW failed (winerror={err})")

        self._kernel32 = kernel32
        self._handle = int(handle)

        try:
            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            flags = 0
            if kill_on_close:
                flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if active_process_limit > 0:
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                info.BasicLimitInformation.ActiveProcessLimit = active_process_limit
            if memory_limit_bytes > 0:
                flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY
                info.ProcessMemoryLimit = memory_limit_bytes
                info.JobMemoryLimit = memory_limit_bytes
            info.BasicLimitInformation.LimitFlags = flags

            ok = kernel32.SetInformationJobObject(
                wintypes.HANDLE(self._handle),
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if not ok:
                err = ctypes.get_last_error()
                raise JobObjectError(err, f"SetInformationJobObject failed (winerror={err})")
        except Exception:
            self.close()
            raise

    @property
    def is_active(self) -> bool:
        return self._handle is not None

    def assign_pid(self, pid: int) -> None:
        """Attach process *pid* to this Job Object."""
        if self._handle is None or self._kernel32 is None:  # pragma: no cover
            return
        proc_handle = self._kernel32.OpenProcess(
            PROCESS_SET_QUOTA | PROCESS_TERMINATE,
            False,
            wintypes.DWORD(pid),
        )
        if not proc_handle:
            err = ctypes.get_last_error()
            raise JobObjectError(err, f"OpenProcess(pid={pid}) failed (winerror={err})")
        try:
            ok = self._kernel32.AssignProcessToJobObject(
                wintypes.HANDLE(self._handle),
                wintypes.HANDLE(proc_handle),
            )
            if not ok:
                err = ctypes.get_last_error()
                raise JobObjectError(err, f"AssignProcessToJobObject(pid={pid}) failed (winerror={err})")
        finally:
            self._kernel32.CloseHandle(wintypes.HANDLE(proc_handle))

    def terminate(self, exit_code: int = 1) -> None:
        """Force-terminate all processes currently assigned to this Job Object."""
        if self._handle is None or self._kernel32 is None:  # pragma: no cover
            return
        self._kernel32.TerminateJobObject(wintypes.HANDLE(self._handle), wintypes.UINT(exit_code))

    def close(self) -> None:
        """Close the Job Object handle (also kills all processes if kill_on_close=True)."""
        if self._handle is not None and self._kernel32 is not None:
            handle = self._handle
            self._handle = None
            self._kernel32.CloseHandle(wintypes.HANDLE(handle))

    def __enter__(self) -> WindowsJobObject:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

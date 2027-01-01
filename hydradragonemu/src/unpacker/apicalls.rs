use std::collections::HashMap;
use super::guest_emu::GuestEmu;

/// String argument encoding type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringType {
    Ansi,
    Wide,
}

/// Metadata specification for a hooked Windows API.
#[derive(Debug, Clone, Copy)]
pub struct ApiStubSpec {
    pub name: &'static str,
    pub arg_count: usize,
    pub default_ret: u64,
    pub string_args: &'static [(usize, StringType)],
}

macro_rules! api_specs {
    ($( $name:literal ( $argc:literal $(, [ $( ( $s_idx:literal , $s_type:ident ) ),* $(,)? ] )? ) -> $ret:expr );* $(;)?) => {
        pub static API_STUB_TABLE: &[ApiStubSpec] = &[
            $(
                ApiStubSpec {
                    name: $name,
                    arg_count: $argc,
                    default_ret: $ret,
                    string_args: &[ $( $( ($s_idx, StringType::$s_type) ),* )? ],
                },
            )*
        ];
    };
}

// Table of common Windows API stubs defined concisely via declarative DSL
api_specs! {
    // --- File APIs ---
    "createfilea"(7, [ (0, Ansi) ]) -> 0x1000;
    "createfilew"(7, [ (0, Wide) ]) -> 0x1000;
    "readfile"(5) -> 1;
    "writefile"(5) -> 1;
    "findfirstfilew"(2, [ (0, Wide) ]) -> 0x2000;
    "findfirstfilea"(2, [ (0, Ansi) ]) -> 0x2000;
    "findnextfilew"(2) -> 1;
    "findnextfilea"(2) -> 1;
    "findclose"(1) -> 1;
    "movefileexw"(3, [ (0, Wide), (1, Wide) ]) -> 1;
    "movefileexa"(3, [ (0, Ansi), (1, Ansi) ]) -> 1;
    "movefilew"(2, [ (0, Wide), (1, Wide) ]) -> 1;
    "movefilea"(2, [ (0, Ansi), (1, Ansi) ]) -> 1;
    "deletefilew"(1, [ (0, Wide) ]) -> 1;
    "deletefilea"(1, [ (0, Ansi) ]) -> 1;
    "getfileattributesw"(1, [ (0, Wide) ]) -> 0x80;
    "getfileattributesa"(1, [ (0, Ansi) ]) -> 0x80;
    "copyfilew"(3, [ (0, Wide), (1, Wide) ]) -> 1;
    "copyfilea"(3, [ (0, Ansi), (1, Ansi) ]) -> 1;
    "copyfileexw"(6, [ (0, Wide), (1, Wide) ]) -> 1;
    "copyfileexa"(6, [ (0, Ansi), (1, Ansi) ]) -> 1;
    "closehandle"(1) -> 1;
    "getfilesize"(2) -> 1024;
    "setfilepointer"(4) -> 0;
    "gettemppatha"(2) -> 14;
    "gettemppathw"(2) -> 14;
    "gettempfilenamea"(4, [ (0, Ansi), (1, Ansi) ]) -> 1;
    "gettempfilenamew"(4, [ (0, Wide), (1, Wide) ]) -> 1;

    // --- Registry APIs ---
    "regopenkeya"(3, [ (1, Ansi) ]) -> 0;
    "regopenkeyw"(3, [ (1, Wide) ]) -> 0;
    "regopenkeyexa"(5, [ (1, Ansi) ]) -> 0;
    "regopenkeyexw"(5, [ (1, Wide) ]) -> 0;
    "regcreatekeya"(3, [ (1, Ansi) ]) -> 0;
    "regcreatekeyw"(3, [ (1, Wide) ]) -> 0;
    "regcreatekeyexa"(9, [ (1, Ansi) ]) -> 0;
    "regcreatekeyexw"(9, [ (1, Wide) ]) -> 0;
    "regqueryvaluea"(4, [ (1, Ansi) ]) -> 0;
    "regqueryvaluew"(4, [ (1, Wide) ]) -> 0;
    "regqueryvalueexa"(6, [ (1, Ansi) ]) -> 0;
    "regqueryvalueexw"(6, [ (1, Wide) ]) -> 0;
    "regsetvaluea"(5, [ (1, Ansi), (3, Ansi) ]) -> 0;
    "regsetvaluew"(5, [ (1, Wide), (3, Wide) ]) -> 0;
    "regsetvalueexa"(6, [ (1, Ansi) ]) -> 0;
    "regsetvalueexw"(6, [ (1, Wide) ]) -> 0;
    "regdeletekeya"(2, [ (1, Ansi) ]) -> 0;
    "regdeletekeyw"(2, [ (1, Wide) ]) -> 0;
    "regdeletekeyexa"(4, [ (1, Ansi) ]) -> 0;
    "regdeletekeyexw"(4, [ (1, Wide) ]) -> 0;
    "regdeletevaluea"(2, [ (1, Ansi) ]) -> 0;
    "regdeletevaluew"(2, [ (1, Wide) ]) -> 0;
    "regclosekey"(1) -> 0;

    // --- Process & Command Execution APIs ---
    "createprocessa"(10, [ (0, Ansi), (1, Ansi) ]) -> 1;
    "createprocessw"(10, [ (0, Wide), (1, Wide) ]) -> 1;
    "shellexecutea"(6, [ (1, Ansi), (2, Ansi), (3, Ansi), (4, Ansi) ]) -> 42;
    "shellexecutew"(6, [ (1, Wide), (2, Wide), (3, Wide), (4, Wide) ]) -> 42;
    "shellexecuteexa"(1) -> 1;
    "shellexecuteexw"(1) -> 1;
    "winexec"(2, [ (0, Ansi) ]) -> 32;
    "openprocess"(3) -> 0x1020;
    "terminateprocess"(2) -> 1;
    "exitprocess"(1) -> 0;
    "getcurrentprocess"(0) -> 0xFFFFFFFFFFFFFFFFu64;
    "getcurrentprocessid"(0) -> 1234;
    // CRT start-up (security cookie): no arguments, so the call site has no pushes to
    // count and the run used to stop here as "indeterminate argument count".
    "getcurrentthreadid"(0) -> 1236;
    "getcurrentthread"(0) -> 0xFFFFFFFFFFFFFFFEu64;
    "getsystemtimeasfiletime"(1) -> 0;
    // Start-up calls that stopped the run for lack of an argument count (the most
    // frequent stops over clean and malicious samples). Plain values only.
    "initializecriticalsectionex"(3) -> 1;
    "seterrormode"(1) -> 0;
    "getprocessheap"(0) -> 0x150000;

    // --- Heap, process environment and CRT startup (handlers in handle_api_call) ---
    "heapcreate"(3) -> 0x150000;
    "heapalloc"(3) -> 0;
    "heaprealloc"(4) -> 0;
    "heapfree"(3) -> 1;
    "rtlallocateheap"(3) -> 0;
    "rtlfreeheap"(3) -> 1;
    "getcommandlinea"(0) -> 0;
    "getcommandlinew"(0) -> 0;
    "getenvironmentstrings"(0) -> 0;
    "getenvironmentstringsa"(0) -> 0;
    "getenvironmentstringsw"(0) -> 0;
    "freeenvironmentstringsa"(1) -> 1;
    "freeenvironmentstringsw"(1) -> 1;
    "getwindowsdirectorya"(2) -> 0;
    "getwindowsdirectoryw"(2) -> 0;
    "getsystemdirectorya"(2) -> 0;
    "getsystemdirectoryw"(2) -> 0;
    "encodepointer"(1) -> 0;
    "decodepointer"(1) -> 0;
    "lstrcpyna"(3) -> 0;
    "lstrcpynw"(3) -> 0;
    "lstrcpya"(2) -> 0;
    "lstrcpyw"(2) -> 0;
    "initializecriticalsection"(1) -> 0;
    "initializecriticalsectionandspincount"(2) -> 1;
    "entercriticalsection"(1) -> 0;
    "leavecriticalsection"(1) -> 0;
    "deletecriticalsection"(1) -> 0;
    "coinitialize"(1) -> 0;
    "coinitializeex"(2) -> 0;
    "getdc"(1) -> 0x1234;
    "releasedc"(2) -> 1;
    "isbadreadptr"(2) -> 0;
    "isbadwriteptr"(2) -> 0;
    "getsystemdefaultlangid"(0) -> 0x409;
    "getuserdefaultlangid"(0) -> 0x409;
    "enumdesktopsa"(3) -> 1;
    "createwindowexa"(12) -> 0x2000;
    "createwindowexw"(12) -> 0x2000;
    // msvcrt / ucrt (cdecl through their DLL name)
    "p__fmode"(0) -> 0;
    "p__commode"(0) -> 0;
    "getmainargs"(5) -> 0;
    "wgetmainargs"(5) -> 0;
    "get_initial_narrow_environment"(0) -> 0;
    "getversion"(0) -> 0x23F00206;
    "createeventw"(4) -> 0x1100;
    "createeventa"(4) -> 0x1104;
    "etweventunregister"(1) -> 0;
    // CRT (cdecl, see `is_cdecl_api`): no initializer table run, no app type. Keys are
    // normalized names: leading underscores are dropped (`normalize_api_name`).
    "initterm"(2) -> 0;
    "set_app_type"(1) -> 0;
    "cexit"(0) -> 0;
    // Fiber / thread local storage: a slot index, empty slots.
    "flsalloc"(1) -> 1;
    "flsgetvalue"(1) -> 0;
    "flssetvalue"(2) -> 1;
    "tlsalloc"(0) -> 1;
    "tlsgetvalue"(1) -> 0;
    "tlssetvalue"(2) -> 1;
    // Succeeds with the caller's zeroed version structure.
    "getversionexw"(1) -> 1;
    "getversionexa"(1) -> 1;
    // Previous top-level filter: none.
    "setunhandledexceptionfilter"(1) -> 0;
    // Atomic operations on a caller's variable (handlers in handle_api_call).
    "interlockedincrement"(1) -> 1;
    "interlockeddecrement"(1) -> 0;
    "interlockedexchange"(2) -> 0;
    "interlockedexchangeadd"(2) -> 0;
    "interlockedcompareexchange"(3) -> 0;
    "getacp"(0) -> 1252;
    "getoemcp"(0) -> 437;
    "getsystemdefaultlcid"(0) -> 0x409;
    "getuserdefaultlcid"(0) -> 0x409;
    // CRT SEH frame handlers (msvcrt, cdecl), reached through the SEH dispatch:
    // ExceptionContinueSearch, so the next frame handles it. 0 would retry the
    // faulting instruction until the SEH limit.
    "except_handler3"(4) -> 1;
    "except_handler4_common"(6) -> 1;

    // --- System information, strings, UI and threads (handlers in handle_api_call
    // where the value alone is not enough). The runs that stopped here for want of an
    // argument count (profile 2026-10-30): PathFileExistsA 34, comctl32 #17 20,
    // WideCharToMultiByte 12, and one or two each for the rest.
    "getsysteminfo"(1) -> 0;
    "getnativesysteminfo"(1) -> 0;
    "iswow64process"(2) -> 1;
    "getvolumeinformationa"(8, [ (0, Ansi) ]) -> 1;
    "getvolumeinformationw"(8, [ (0, Wide) ]) -> 1;
    "getlogicaldrivestringsa"(2) -> 0;
    "getlogicaldrivestringsw"(2) -> 0;
    "getthreadlocale"(0) -> 0x409;
    // Not there: a dropper checking for its own copy goes on installing.
    "pathfileexistsa"(1, [ (0, Ansi) ]) -> 0;
    "pathfileexistsw"(1, [ (0, Wide) ]) -> 0;
    "widechartomultibyte"(8) -> 0;
    "multibytetowidechar"(6) -> 0;
    "charnexta"(1) -> 0;
    "charnextw"(1) -> 0;
    "charpreva"(2) -> 0;
    "charprevw"(2) -> 0;
    "lstrlena"(1) -> 0;
    "lstrlenw"(1) -> 0;
    "lstrcmpa"(2) -> 0;
    "lstrcmpw"(2) -> 0;
    "lstrcmpia"(2) -> 0;
    "lstrcmpiw"(2) -> 0;
    // C runtime memory / string functions (msvcrt, ucrtbase; a leading `_` is
    // dropped by `normalize_api_name`). Done for real below: code that copies its
    // encrypted config with memcpy or finds a section with strncmp needs the result.
    "memcpy"(3) -> 0;
    "memmove"(3) -> 0;
    "memset"(3) -> 0;
    "memcmp"(3) -> 0;
    "strlen"(1) -> 0;
    "wcslen"(1) -> 0;
    "strcmp"(2) -> 0;
    "wcscmp"(2) -> 0;
    "stricmp"(2) -> 0;
    "strcmpi"(2) -> 0;
    "wcsicmp"(2) -> 0;
    "strncmp"(3) -> 0;
    "wcsncmp"(3) -> 0;
    "strnicmp"(3) -> 0;
    "wcsnicmp"(3) -> 0;
    "strcpy"(2) -> 0;
    "wcscpy"(2) -> 0;
    "strncpy"(3) -> 0;
    "wcsncpy"(3) -> 0;
    "stdio_common_vsprintf"(6) -> 0;
    "stdio_common_vsprintf_s"(6) -> 0;
    "stdio_common_vsnprintf_s"(7) -> 0;
    "stdio_common_vswprintf"(6) -> 0;
    "stdio_common_vswprintf_s"(6) -> 0;
    "stdio_common_vsnwprintf_s"(7) -> 0;
    "vsprintf"(3) -> 0;
    "vswprintf"(3) -> 0;
    "vsnprintf"(4) -> 0;
    "vsnwprintf"(4) -> 0;
    "findatoma"(1, [ (0, Ansi) ]) -> 0;
    "findatomw"(1, [ (0, Wide) ]) -> 0;
    "addatoma"(1, [ (0, Ansi) ]) -> 0xC000;
    "addatomw"(1, [ (0, Wide) ]) -> 0xC000;
    "globalfindatoma"(1, [ (0, Ansi) ]) -> 0;
    "globalfindatomw"(1, [ (0, Wide) ]) -> 0;
    "globaladdatoma"(1, [ (0, Ansi) ]) -> 0xC000;
    "globaladdatomw"(1, [ (0, Wide) ]) -> 0xC000;
    // A thread handle; the thread itself is not run.
    "createthread"(6) -> 0x1200;
    "waitforsingleobject"(2) -> 0;
    "waitformultipleobjects"(4) -> 0;
    "ntqueryinformationtoken"(5) -> 0;
    "cocreateguid"(1) -> 0;
    "registerclassa"(1) -> 0xC001;
    "registerclassw"(1) -> 0xC001;
    "registerclassexa"(1) -> 0xC001;
    "registerclassexw"(1) -> 0xC001;
    "sendmessagea"(4) -> 0;
    "sendmessagew"(4) -> 0;
    "postmessagea"(4) -> 1;
    "postmessagew"(4) -> 1;
    "loadicona"(2) -> 0x2100;
    "loadiconw"(2) -> 0x2100;
    "loadcursora"(2) -> 0x2104;
    "loadcursorw"(2) -> 0x2104;
    "getdcex"(3) -> 0x1234;
    "initcommoncontrols"(0) -> 0;
    "initcommoncontrolsex"(1) -> 1;
    "p__environ"(0) -> 0;
    "p__wenviron"(0) -> 0;
    // Second round (profile 2026-10-30): CreateDirectory 30, the rest one or two each.
    "createdirectorya"(2, [ (0, Ansi) ]) -> 1;
    "createdirectoryw"(2, [ (0, Wide) ]) -> 1;
    "createdirectoryexa"(3, [ (1, Ansi) ]) -> 1;
    "createdirectoryexw"(3, [ (1, Wide) ]) -> 1;
    // A snapshot with nothing in it: the First calls say there is no entry.
    "createtoolhelp32snapshot"(2) -> 0x1300;
    "process32first"(2) -> 0;
    "process32firstw"(2) -> 0;
    "process32next"(2) -> 0;
    "process32nextw"(2) -> 0;
    "module32first"(2) -> 0;
    "module32firstw"(2) -> 0;
    "module32next"(2) -> 0;
    "module32nextw"(2) -> 0;
    "thread32first"(2) -> 0;
    "thread32next"(2) -> 0;
    "oleinitialize"(1) -> 0;
    "oleuninitialize"(0) -> 0;
    "couninitialize"(0) -> 0;
    "registerwindowmessagea"(1, [ (0, Ansi) ]) -> 0xC100;
    "registerwindowmessagew"(1, [ (0, Wide) ]) -> 0xC100;
    "getmessageextrainfo"(0) -> 0;
    "mapvirtualkeya"(2) -> 0;
    "mapvirtualkeyw"(2) -> 0;
    "freeconsole"(0) -> 1;
    "allocconsole"(0) -> 1;
    "getthreaddesktop"(1) -> 0x30;
    "colorcorrectpalette"(4) -> 1;
    // Third round (profile 2026-10-30): GetStartupInfoA 34, MessageBoxIndirect 34.
    "getstartupinfoa"(1) -> 0;
    "getstartupinfow"(1) -> 0;
    // IDOK: nobody is there to press another button.
    "messageboxa"(4, [ (1, Ansi), (2, Ansi) ]) -> 1;
    "messageboxw"(4, [ (1, Wide), (2, Wide) ]) -> 1;
    "messageboxexa"(5, [ (1, Ansi), (2, Ansi) ]) -> 1;
    "messageboxexw"(5, [ (1, Wide), (2, Wide) ]) -> 1;
    "messageboxindirecta"(1) -> 1;
    "messageboxindirectw"(1) -> 1;
    // STD_INPUT / OUTPUT / ERROR_HANDLE (-10 / -11 / -12) -> a console handle each.
    "getstdhandle"(1) -> 0x14;
    "setstdhandle"(2) -> 1;
    "setfileattributesa"(2, [ (0, Ansi) ]) -> 1;
    "setfileattributesw"(2, [ (0, Wide) ]) -> 1;
    "seturlcacheentryinfoa"(3, [ (0, Ansi) ]) -> 1;
    "seturlcacheentryinfow"(3, [ (0, Wide) ]) -> 1;
    // S_OK with the caller's DLLVERSIONINFO left as it is.
    "dllgetversion"(1) -> 0;
    "isuseranadmin"(0) -> 1;
    // Fourth round: what the runs that got past GetStartupInfo met next.
    // Global / Local memory: blocks of the HeapAlloc arena (fixed: handle = pointer).
    // GlobalAlloc used to return 0 for want of a stub: the program got a null block.
    "globalalloc"(2) -> 0;
    "localalloc"(2) -> 0;
    "globalrealloc"(3) -> 0;
    "localrealloc"(3) -> 0;
    "globalfree"(1) -> 0;
    "localfree"(1) -> 0;
    "globallock"(1) -> 0;
    "locallock"(1) -> 0;
    "globalunlock"(1) -> 1;
    "localunlock"(1) -> 1;
    "globalhandle"(1) -> 0;
    "localhandle"(1) -> 0;
    "globalsize"(1) -> 0;
    "localsize"(1) -> 0;
    // Condition variables and slim locks: one thread, nothing to wait for.
    "initializeconditionvariable"(1) -> 0;
    "wakeconditionvariable"(1) -> 0;
    "wakeallconditionvariable"(1) -> 0;
    "sleepconditionvariablecs"(3) -> 1;
    "sleepconditionvariablesrw"(4) -> 1;
    "initializesrwlock"(1) -> 0;
    "acquiresrwlockexclusive"(1) -> 0;
    "acquiresrwlockshared"(1) -> 0;
    "releasesrwlockexclusive"(1) -> 0;
    "releasesrwlockshared"(1) -> 0;
    "tryacquiresrwlockexclusive"(1) -> 1;
    "tryacquiresrwlockshared"(1) -> 1;
    "arefileapisansi"(0) -> 1;
    "getcpinfo"(2) -> 1;
    "getusernamea"(2) -> 1;
    "getusernamew"(2) -> 1;
    // Not found.
    "searchpatha"(6, [ (1, Ansi) ]) -> 0;
    "searchpathw"(6, [ (1, Wide) ]) -> 0;
    "urlcombinea"(5, [ (0, Ansi), (1, Ansi) ]) -> 0x80004005;
    "urlcombinew"(5, [ (0, Wide), (1, Wide) ]) -> 0x80004005;
    "isappthemed"(0) -> 0;
    "setfiletime"(4) -> 1;

    // --- Network APIs ---
    "winhttpopen"(5, [ (0, Wide) ]) -> 0x3000;
    "winhttpconnect"(4, [ (1, Wide) ]) -> 0x3004;
    "winhttpopenrequest"(7, [ (1, Wide), (2, Wide) ]) -> 0x3008;
    "winhttpsendrequest"(7) -> 1;
    "winhttpreceiveresponse"(2) -> 1;
    "winhttpreaddata"(4) -> 1;
    "winhttpclosehandle"(1) -> 1;
    "internetopena"(5, [ (0, Ansi) ]) -> 0x3000;
    "internetopenw"(5, [ (0, Wide) ]) -> 0x3000;
    "internetconnecta"(8, [ (1, Ansi) ]) -> 0x3004;
    "internetconnectw"(8, [ (1, Wide) ]) -> 0x3004;
    "httpopenrequesta"(8, [ (1, Ansi), (2, Ansi) ]) -> 0x3008;
    "httpopenrequestw"(8, [ (1, Wide), (2, Wide) ]) -> 0x3008;
    "httpsendrequesta"(5) -> 1;
    "httpsendrequestw"(5) -> 1;
    "internetclosehandle"(1) -> 1;
    "urldownloadtofilea"(5, [ (1, Ansi), (2, Ansi) ]) -> 0;
    "urldownloadtofilew"(5, [ (1, Wide), (2, Wide) ]) -> 0;
    "wsastartup"(2) -> 0;
    "wsacleanup"(0) -> 0;
    "socket"(3) -> 0x5000;
    "connect"(3) -> 0;
    "wsaconnect"(7) -> 0;
    "send"(4) -> 1;
    "recv"(4) -> 0;
    "closesocket"(1) -> 0;
    "getaddrinfo"(4, [ (0, Ansi) ]) -> 0;
    "getaddrinfow"(4, [ (0, Wide) ]) -> 0;
    "freeaddrinfo"(1) -> 0;
    "gethostbyname"(1, [ (0, Ansi) ]) -> 0;

    // --- Crypto APIs ---
    "cryptacquirecontexta"(5, [ (1, Ansi), (2, Ansi) ]) -> 1;
    "cryptacquirecontextw"(5, [ (1, Wide), (2, Wide) ]) -> 1;
    "cryptreleasecontext"(2) -> 1;
    "cryptgenrandom"(3) -> 1;
    "cryptcreatehash"(5) -> 1;
    "crypthashdata"(4) -> 1;
    "cryptderivekey"(5) -> 1;
    "cryptdestroyhash"(1) -> 1;
    "cryptdestroykey"(1) -> 1;
    "cryptencrypt"(7) -> 1;
    "cryptdecrypt"(7) -> 1;
    "bcryptopenalgorithmprovider"(4, [ (1, Wide) ]) -> 0;
    "bcryptclosealgorithmprovider"(2) -> 0;
    "bcryptgenrandom"(4) -> 0;
    "bcryptencrypt"(10) -> 0;
    "bcryptdecrypt"(10) -> 0;

    // --- Time & Anti-Evasion APIs ---
    "gettickcount"(0) -> 100_000;
    "gettickcount64"(0) -> 100_000;
    "timegettime"(0) -> 100_000;
    "queryperformancecounter"(1) -> 1;
    "queryperformancefrequency"(1) -> 1;
    "sleep"(1) -> 0;
    "sleepex"(2) -> 0;
    "isdebuggerpresent"(0) -> 0;
    "checkremotedebuggerpresent"(2) -> 1;
    "addvectoredexceptionhandler"(2) -> 1;
    "rtladdvectoredexceptionhandler"(2) -> 1;
    "removevectoredexceptionhandler"(1) -> 1;
    "rtlremovevectoredexceptionhandler"(1) -> 1;

    // --- Module & Memory APIs ---
    "loadlibrarya"(1, [ (0, Ansi) ]) -> FAKE_MODULE_BASE;
    "loadlibraryw"(1, [ (0, Wide) ]) -> FAKE_MODULE_BASE;
    "loadlibraryexa"(3, [ (0, Ansi) ]) -> FAKE_MODULE_BASE;
    "loadlibraryexw"(3, [ (0, Wide) ]) -> FAKE_MODULE_BASE;
    "freelibrary"(1) -> 1;
    "getprocaddress"(2, [ (1, Ansi) ]) -> 0x7F080000;
    "getmodulehandlea"(1, [ (0, Ansi) ]) -> 0x400000;
    "getmodulehandlew"(1, [ (0, Wide) ]) -> 0x400000;
    "getmodulehandleexa"(3, [ (1, Ansi) ]) -> 1;
    "getmodulehandleexw"(3, [ (1, Wide) ]) -> 1;
    "getmodulefilenamea"(3) -> 12;
    "getmodulefilenamew"(3) -> 12;
    "virtualalloc"(4) -> 0x20000000;
    "virtualallocex"(5) -> 0x20000000;
    "virtualfree"(3) -> 1;
    "virtualprotect"(4) -> 1;
    "getlasterror"(0) -> 0;
    "setlasterror"(1) -> 0;
}

/// Normalizes an API name for lookup (removes prefixes, dll names, ordinal or stdcall decoration).
pub fn normalize_api_name(raw: &str) -> String {
    let mut s = raw;
    if let Some(pos) = s.rfind('!') {
        s = &s[pos + 1..];
    } else if let Some(pos) = s.rfind('.') {
        s = &s[pos + 1..];
    }
    let s = s.trim_start_matches("__imp_").trim_start_matches('_');
    let s = if let Some(at) = s.find('@') {
        &s[..at]
    } else {
        s
    };
    s.to_ascii_lowercase()
}

/// [`normalize_api_name`], borrowing the input where it is already normal.
///
/// The API hook normalises on every call — seven times per call across the
/// dispatch — and each used to allocate a fresh `String` for a name that was
/// already lower case.
pub fn normalize_api_name_cow(raw: &str) -> std::borrow::Cow<'_, str> {
    let mut s = raw;
    if let Some(pos) = s.rfind('!') {
        s = &s[pos + 1..];
    } else if let Some(pos) = s.rfind('.') {
        s = &s[pos + 1..];
    }
    let s = s.trim_start_matches("__imp_").trim_start_matches('_');
    let s = if let Some(at) = s.find('@') { &s[..at] } else { s };
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(s.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

/// Look up API stub metadata by function name.
///
/// Through a hash index rather than a scan of the table: the API hook runs on
/// every call, and an emulated `isspace` loop calls it millions of times.
pub fn get_api_spec(api_name: &str) -> Option<&'static ApiStubSpec> {
    use std::sync::OnceLock;
    static INDEX: OnceLock<HashMap<&'static str, &'static ApiStubSpec>> = OnceLock::new();
    let index = INDEX.get_or_init(|| API_STUB_TABLE.iter().map(|s| (s.name, s)).collect());
    let normalized = normalize_api_name_cow(api_name);
    index.get(normalized.as_ref()).copied()
}

/// Stub metadata for an API imported by ordinal, which only means something with
/// its DLL: comctl32 #17 is InitCommonControls, shell32 #680 IsUserAnAdmin.
pub fn get_ordinal_spec(api_name: &str, dll_name: Option<&str>) -> Option<&'static ApiStubSpec> {
    let dll = dll_name?.to_ascii_lowercase();
    let dll = dll.trim_end_matches(".dll");
    let ordinal = normalize_api_name(api_name);
    let ordinal = ordinal
        .trim_start_matches("ordinal")
        .trim_start_matches('_');
    match (dll, ordinal) {
        ("comctl32", "17") => get_api_spec("initcommoncontrols"),
        ("shell32", "680") => get_api_spec("isuseranadmin"),
        _ => None,
    }
}

/// State kept across emulated API calls (handle generation, search iterations, simulated ticks, dynamic hooks, mapped buffers).
#[derive(Debug, Clone)]
pub struct ApiState {
    pub next_file_handle: u64,
    pub next_hook_addr: u64,
    pub next_alloc_addr: u64,
    pub image_base: u64,
    pub dll_bases: HashMap<String, u64>,
    pub find_handles: HashMap<u64, u32>,
    pub file_handles: HashMap<u64, (String, bool)>,
    /// Bytes of the file being emulated, for self-reading loaders
    /// (GetModuleFileName -> CreateFile -> SetFilePointer -> ReadFile).
    pub sample_data: std::sync::Arc<Vec<u8>>,
    /// Current offset of every self-file handle.
    pub file_positions: HashMap<u64, u64>,
    /// Path `GetModuleFileName*` reports for the emulated module.
    pub self_path: String,
    pub simulated_tick_count: u64,
    pub is_64: bool,
    pub dns_cache: HashMap<String, [u8; 4]>,
    pub ip_to_host: HashMap<[u8; 4], String>,
    pub next_fake_ip_index: usize,
    pub net_stub_base: u64,
    pub net_stub_offset: u64,
    pub net_stub_mapped: u64,
    /// Bump allocator for HeapAlloc: [heap_cur, heap_end) is mapped and free.
    pub heap_cur: u64,
    pub heap_end: u64,
    /// Size of every block HeapAlloc gave out (HeapReAlloc copies that much).
    pub heap_sizes: HashMap<u64, u64>,
    /// Command line, environment, CRT globals: written once per run.
    pub scratch: HashMap<&'static str, u64>,
    /// Section objects (NtCreateSection): handle -> (backing file, size, SEC_IMAGE).
    pub sections: HashMap<u64, (Option<String>, u64, bool)>,
    /// Where a section is mapped: every view of it is that memory (a writable and an
    /// executable view of one section is how JIT code is written and then run).
    pub section_views: HashMap<u64, (u64, u64)>,
    /// Next entry a Toolhelp module walk (Module32First/Next) hands out.
    pub toolhelp_index: usize,
}

impl Default for ApiState {
    fn default() -> Self {
        Self {
            next_file_handle: 0x1000,
            next_hook_addr: 0x7F080000,
            next_alloc_addr: ALLOC_BASE,
            image_base: 0x400000,
            dll_bases: HashMap::new(),
            find_handles: HashMap::new(),
            file_handles: HashMap::new(),
            sample_data: std::sync::Arc::new(Vec::new()),
            file_positions: HashMap::new(),
            self_path: String::new(),
            simulated_tick_count: 100_000,
            is_64: false,
            dns_cache: HashMap::new(),
            ip_to_host: HashMap::new(),
            next_fake_ip_index: 0,
            net_stub_base: 0x78000000,
            net_stub_offset: 0,
            net_stub_mapped: 0,
            heap_cur: 0,
            heap_end: 0,
            heap_sizes: HashMap::new(),
            scratch: HashMap::new(),
            sections: HashMap::new(),
            section_views: HashMap::new(),
            toolhelp_index: 0,
        }
    }
}

impl ApiState {
    /// Whether `path` is the emulated module's own path (the one
    /// `GetModuleFileName*` reports), so reads from it serve the sample bytes.
    pub fn is_self_path(&self, path: &str) -> bool {
        fn norm(s: &str) -> String {
            s.replace('/', "\\").to_ascii_lowercase()
        }
        norm(path) == norm(&self.self_path)
    }

    pub fn is_self_handle(&self, handle: u64) -> bool {
        self.file_positions.contains_key(&handle)
    }

    /// Resolves a hostname to a unique RFC 5737 TEST-NET address (TEST-NET-1, TEST-NET-2, TEST-NET-3)
    /// or extended private range (10.200.x.y) without rollover or overwriting previous host mappings,
    /// recording both hostname -> IP and IP -> hostname so `connect()` calls can map
    /// the socket address back to the original domain name.
    pub fn resolve_or_assign_fake_ip(&mut self, host: &str) -> [u8; 4] {
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(&ip) = self.dns_cache.get(&clean) {
            return ip;
        }
        let idx = self.next_fake_ip_index;
        self.next_fake_ip_index += 1;

        let fake_ip = if idx < 254 {
            // RFC 5737 TEST-NET-1: 192.0.2.1 .. 192.0.2.254
            [192, 0, 2, (idx + 1) as u8]
        } else if idx < 508 {
            // RFC 5737 TEST-NET-2: 198.51.100.1 .. 198.51.100.254
            [198, 51, 100, (idx - 254 + 1) as u8]
        } else if idx < 762 {
            // RFC 5737 TEST-NET-3: 203.0.113.1 .. 203.0.113.254
            [203, 0, 113, (idx - 508 + 1) as u8]
        } else {
            // Extended private range (10.200.x.y) to prevent collision or rollover
            let ext_idx = idx - 762;
            let subnet = ((ext_idx / 254) % 250) as u8;
            let host_num = ((ext_idx % 254) + 1) as u8;
            [10, 200, subnet, host_num]
        };

        self.dns_cache.insert(clean.clone(), fake_ip);
        self.ip_to_host.insert(fake_ip, clean);
        fake_ip
    }
}

/// Allocates memory from the dedicated network stub region (0x78000000..0x7F000000), avoiding 64KB padding per call.
/// Maps 64KB pages on demand and never wraps around or overwrites previous structures.
/// Returns 0 on allocation or mapping failure.
pub fn alloc_net_stub<E: GuestEmu>(uc: &mut E, api_state: &mut ApiState, size: usize) -> u64 {
    let aligned = (size + 15) & !15;
    let needed_end = api_state.net_stub_offset + (aligned as u64);

    // Map additional 64KB pages on demand if needed
    while needed_end > api_state.net_stub_mapped {
        let map_addr = api_state.net_stub_base + api_state.net_stub_mapped;
        // Safety bound: do not collide with HOOK_ADDR at 0x7F000000
        if map_addr >= 0x7F000000 {
            log::warn!("Network stub pool exhausted (reached HOOK_ADDR limit)");
            return 0;
        }
        if uc.mem_map(map_addr, 0x10000).is_err() {
            log::warn!("Failed to mem_map network stub page at {:#x}", map_addr);
            return 0;
        }
        api_state.net_stub_mapped += 0x10000;
    }

    let addr = api_state.net_stub_base + api_state.net_stub_offset;
    api_state.net_stub_offset += aligned as u64;
    addr
}

/// Parses a sockaddr_in structure at `addr`, returning (IPv4 bytes, port) if family == AF_INET (2).
pub fn parse_sockaddr<E: GuestEmu>(uc: &E, addr: u64, len: usize) -> Option<([u8; 4], u16)> {
    if addr < 0x10000 || len < 8 {
        return None;
    }
    let mut buf = [0u8; 8];
    if uc.mem_read(addr, &mut buf).is_err() {
        return None;
    }
    let family = u16::from_le_bytes([buf[0], buf[1]]);
    if family == 2 {
        // AF_INET: family (2 bytes), port (2 bytes BE), IPv4 (4 bytes)
        let port = u16::from_be_bytes([buf[2], buf[3]]);
        let ip = [buf[4], buf[5], buf[6], buf[7]];
        Some((ip, port))
    } else {
        None
    }
}

/// Formats an IP:port endpoint, translating known synthetic IPs back to their original hostnames.
pub fn format_endpoint(api_state: &ApiState, ip: [u8; 4], port: u16) -> String {
    if let Some(host) = api_state.ip_to_host.get(&ip) {
        format!("{}:{}", host, port)
    } else {
        format!("{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port)
    }
}

/// Matches a requested DLL name against loaded DLL bases (case-insensitive, optional .dll extension, path stripped).
pub fn find_dll_base(dll_bases: &HashMap<String, u64>, name: &str) -> Option<u64> {
    let mut clean = name.trim().to_ascii_lowercase();
    if let Some(pos) = clean.rfind('\\') {
        clean = clean[pos + 1..].to_string();
    }
    if let Some(pos) = clean.rfind('/') {
        clean = clean[pos + 1..].to_string();
    }
    for (k, &base) in dll_bases {
        let k_lower = k.to_ascii_lowercase();
        if k_lower == clean || k_lower.trim_end_matches(".dll") == clean.trim_end_matches(".dll") {
            return Some(base);
        }
    }
    None
}

/// Maps hooked API addresses to resolved function names and their enclosing DLL.
pub fn resolve_api_and_dll(
    addr: u64,
    dllname_to_functionlist: &HashMap<String, Vec<(String, u64)>>,
) -> (Option<String>, Option<String>) {
    for (dll, functions) in dllname_to_functionlist {
        for (name, hook_addr) in functions {
            if *hook_addr == addr {
                return (Some(name.clone()), Some(dll.clone()));
            }
        }
    }
    (None, None)
}

/// Maps hooked API addresses to resolved function names.
pub fn resolve_api_name(
    _apicall_counter: &HashMap<String, u64>,
    addr: u64,
    dllname_to_functionlist: &HashMap<String, Vec<(String, u64)>>,
) -> Option<String> {
    resolve_api_and_dll(addr, dllname_to_functionlist).0
}

/// Determines if an API uses the __cdecl calling convention (where caller cleans stack on x86)
/// rather than __stdcall (where callee cleans stack).
pub fn is_cdecl_api(api_name: &str, dll_name: Option<&str>) -> bool {
    let norm = normalize_api_name_cow(api_name);
    if norm == "wsprintfa"
        || norm == "wsprintfw"
        || norm == "sprintf"
        || norm == "snprintf"
        || norm == "sscanf"
        || norm == "printf"
        || norm == "snwprintf"
        || norm == "swprintf"
        || norm == "scanf"
    {
        return true;
    }
    if let Some(dll) = dll_name {
        let d = dll.to_ascii_lowercase();
        if d.starts_with("msvcrt")
            || d.starts_with("ucrtbase")
            || d.starts_with("api-ms-win-crt-")
            || d.starts_with("vcruntime")
            || d.starts_with("crtdll")
        {
            return true;
        }
    }
    false
}

/// Reads a null-terminated ANSI C-string from guest memory (up to 512 bytes).
pub fn read_ansi_string<E: GuestEmu>(uc: &E, addr: u64, max_len: usize) -> Option<String> {
    if addr < 0x10000 || addr > 0x7FFFFFFF_FFFF {
        return None;
    }
    let limit = max_len.min(512);
    let mut buf = [0u8; 512];
    let buf = &mut buf[..limit];
    if uc.mem_read(addr, buf).is_err() {
        return None;
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    if len == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..len]).to_string())
}

/// Reads a null-terminated UTF-16LE wide string from guest memory (up to 512 characters).
pub fn read_wide_string<E: GuestEmu>(uc: &E, addr: u64, max_len: usize) -> Option<String> {
    if addr < 0x10000 || addr > 0x7FFFFFFF_FFFF {
        return None;
    }
    let limit = max_len.min(512);
    let mut buf = [0u8; 1024];
    let buf = &mut buf[..limit * 2];
    if uc.mem_read(addr, buf).is_err() {
        return None;
    }
    let mut u16_chars = Vec::with_capacity(limit);
    for chunk in buf.chunks_exact(2) {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        u16_chars.push(code);
    }
    if u16_chars.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&u16_chars))
}

/// Heuristically probes whether an argument value points to a readable, valid null-terminated string.
/// In accordance with safe probing: validates memory range (PE image/heap/stack, excludes null/low/kernel addresses),
/// requires minimum 3 characters, valid printable content, and null termination.
pub fn probe_string_arg<E: GuestEmu>(uc: &E, val: u64, is_wide_hint: bool) -> Option<String> {
    if val < 0x10000 || val > 0x7FFFFFFF_FFFF {
        return None;
    }

    if is_wide_hint {
        if let Some(s) = read_wide_string(uc, val, 512) {
            if s.len() >= 3
                && s.chars()
                    .all(|c| !c.is_control() || c == '\r' || c == '\n' || c == '\t')
            {
                return Some(s);
            }
        }
    }

    if let Some(s) = read_ansi_string(uc, val, 512) {
        if s.len() >= 3
            && s.chars()
                .all(|c| c.is_ascii_graphic() || c == ' ' || c == '\t' || c == '\r' || c == '\n')
        {
            return Some(s);
        }
    }

    if !is_wide_hint {
        if let Some(s) = read_wide_string(uc, val, 512) {
            if s.len() >= 3
                && s.chars()
                    .all(|c| !c.is_control() || c == '\r' || c == '\n' || c == '\t')
            {
                return Some(s);
            }
        }
    }

    None
}

/// Analyzes the call site immediately preceding `ret_addr` to estimate how many arguments were pushed
/// on the stack for a 32-bit x86 stdcall invocation.
/// Inspects backward up to 32 bytes to find the call instruction (indirect, direct, or register)
/// and counts the preceding `push` opcodes.
pub fn estimate_x86_stdcall_arg_count<E: GuestEmu>(uc: &E, ret_addr: u64) -> Option<usize> {
    if ret_addr < 2 {
        return None;
    }
    // Try reading up to 32 bytes before ret_addr. If reading 32 bytes fails (e.g. crosses page boundary),
    // try smaller windows (24, 16, 10, 8, 6).
    let mut read_bytes = None;
    for &try_size in &[32u64, 24, 16, 10, 8, 6] {
        if ret_addr >= try_size {
            let start = ret_addr - try_size;
            let mut buf = vec![0u8; try_size as usize];
            if uc.mem_read(start, &mut buf).is_ok() {
                read_bytes = Some(buf);
                break;
            }
        }
    }
    let buf = read_bytes?;
    let len = buf.len();
    if len < 2 {
        return None;
    }

    // Call instruction ends at index `len`:
    // 1. call dword ptr [mem32] -> FF 15 xx xx xx xx (6 bytes)
    // 2. call reg -> FF D0-D7 (2 bytes)
    // 3. call rel32 -> E8 xx xx xx xx (5 bytes)
    // 4. call dword ptr [reg+off8] -> FF 50..57 xx (3 bytes)
    let call_start_idx = if len >= 6 && buf[len - 6] == 0xFF && buf[len - 5] == 0x15 {
        len - 6
    } else if len >= 2 && buf[len - 2] == 0xFF && (0xD0..=0xD7).contains(&buf[len - 1]) {
        len - 2
    } else if len >= 5 && buf[len - 5] == 0xE8 {
        len - 5
    } else if len >= 3 && buf[len - 3] == 0xFF && (0x50..=0x57).contains(&buf[len - 2]) {
        len - 3
    } else {
        return None;
    };

    let mut curr = call_start_idx;
    let mut push_count = 0;
    while curr > 0 && push_count < 16 {
        // 1-byte push: push reg (0x50 ..= 0x57)
        if (0x50..=0x57).contains(&buf[curr - 1]) {
            push_count += 1;
            curr -= 1;
            continue;
        }
        // 2-byte push: push imm8 (0x6A imm8)
        if curr >= 2 && buf[curr - 2] == 0x6A {
            push_count += 1;
            curr -= 2;
            continue;
        }
        // 5-byte push: push imm32 (0x68 imm32)
        if curr >= 5 && buf[curr - 5] == 0x68 {
            push_count += 1;
            curr -= 5;
            continue;
        }
        // 3-byte push: push [ebp - off8] or [ebp + off8] (0xFF 0x75/0x74 off8)
        if curr >= 3 && buf[curr - 3] == 0xFF && (buf[curr - 2] == 0x75 || buf[curr - 2] == 0x74) {
            push_count += 1;
            curr -= 3;
            continue;
        }
        // 6-byte push: push dword ptr [mem32] (0xFF 0x35 xx xx xx xx)
        if curr >= 6 && buf[curr - 6] == 0xFF && buf[curr - 5] == 0x35 {
            push_count += 1;
            curr -= 6;
            continue;
        }
        break;
    }

    if push_count > 0 {
        Some(push_count)
    } else {
        None
    }
}

/// Heuristically guess a sensible default return value for unknown APIs based on naming conventions.
pub fn guess_default_return(api_name: &str) -> u64 {
    let norm = normalize_api_name_cow(api_name);
    // Native API (not ws2_32's ntohs / ntohl).
    if norm.starts_with("nt") && !norm.starts_with("ntoh") || norm.starts_with("zw") {
        0 // STATUS_SUCCESS
    } else if norm.starts_with("reg") {
        0 // ERROR_SUCCESS
    } else if norm.starts_with("is")
        || norm.starts_with("delete")
        || norm.starts_with("move")
        || norm.starts_with("copy")
        || norm.contains("close")
    {
        1 // TRUE / Success
    } else if norm.starts_with("create") || norm.starts_with("open") {
        0x1000 // Fake HANDLE
    } else if norm.starts_with("gettickcount") || norm.contains("time") {
        100_000
    } else if norm.starts_with("virtualalloc") {
        0x20000000
    } else {
        0
    }
}

/// Writes a simulated WIN32_FIND_DATAA structure to the specified memory buffer (320 bytes).
pub fn write_fake_find_data_a<E: GuestEmu>(uc: &mut E, addr: u64, filename: &str) -> bool {
    if addr < 0x10000 {
        return false;
    }
    // WIN32_FIND_DATAA: 320 bytes
    // dwFileAttributes: DWORD (offset 0) -> 0x80 (FILE_ATTRIBUTE_NORMAL)
    // ftCreationTime: FILETIME (offset 4)
    // ftLastAccessTime: FILETIME (offset 12)
    // ftLastWriteTime: FILETIME (offset 20)
    // nFileSizeHigh: DWORD (offset 28)
    // nFileSizeLow: DWORD (offset 32) -> 1024
    // dwReserved0: DWORD (offset 36)
    // dwReserved1: DWORD (offset 40)
    // cFileName: CHAR[260] (offset 44)
    let mut data = vec![0u8; 320];
    data[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    data[32..36].copy_from_slice(&1024u32.to_le_bytes());

    let bytes = filename.as_bytes();
    let copy_len = bytes.len().min(259);
    data[44..44 + copy_len].copy_from_slice(&bytes[..copy_len]);

    uc.mem_write(addr, &data).is_ok()
}

/// Writes a simulated WIN32_FIND_DATAW structure to the specified memory buffer (592 bytes).
pub fn write_fake_find_data_w<E: GuestEmu>(uc: &mut E, addr: u64, filename: &str) -> bool {
    if addr < 0x10000 {
        return false;
    }
    // WIN32_FIND_DATAW: 592 bytes
    let mut data = vec![0u8; 592];
    data[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    data[32..36].copy_from_slice(&1024u32.to_le_bytes());

    let utf16: Vec<u8> = filename
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let copy_len = utf16.len().min(518);
    data[44..44 + copy_len].copy_from_slice(&utf16[..copy_len]);

    uc.mem_write(addr, &data).is_ok()
}

/// Path the CRT startup is told the program runs from.
const PROGRAM_PATH: &str = "C:\\Users\\user\\Desktop\\sample.exe";
const WINDOWS_DIR: &str = "C:\\Windows";
const SYSTEM_DIR: &str = "C:\\Windows\\system32";
/// Heap arena mapped at a time; blocks above `HEAP_DIRECT` get pages of their own.
const HEAP_ARENA: u64 = 16 << 20;
const HEAP_DIRECT: u64 = 1 << 20;
/// Largest single allocation mapped for the program; a bigger request gets this much.
const ALLOC_MAX: u64 = 64 << 20;

/// The VirtualAlloc / heap area: allocations without a requested address are
/// placed in `[ALLOC_BASE, ALLOC_END)`.
pub const ALLOC_BASE: u64 = 0x2000_0000;
pub const ALLOC_END: u64 = 0x7000_0000;

/// `size` zeroed bytes from fresh pages in the VirtualAlloc area (0 when out of room).
fn alloc_pages<E: GuestEmu>(uc: &mut E, st: &mut ApiState, size: u64) -> u64 {
    let len = (size.clamp(1, ALLOC_MAX) + 0xFFF) & !0xFFF;
    let addr = st.next_alloc_addr;
    if addr.saturating_add(len) >= ALLOC_END || uc.mem_map(addr, len).is_err() {
        return 0;
    }
    st.next_alloc_addr = addr + len + 0x10000;
    addr
}

/// HeapAlloc: 16-byte aligned blocks from a mapped arena (fresh guest pages are
/// zeroed), so thousands of small allocations do not each become a mapped region.
fn heap_alloc<E: GuestEmu>(uc: &mut E, st: &mut ApiState, size: u64) -> u64 {
    let size = size.max(1);
    let addr = if size > HEAP_DIRECT {
        alloc_pages(uc, st, size)
    } else {
        let need = (size + 15) & !15;
        if st.heap_cur == 0 || st.heap_cur + need > st.heap_end {
            let arena = alloc_pages(uc, st, HEAP_ARENA);
            if arena == 0 {
                return 0;
            }
            st.heap_cur = arena;
            st.heap_end = arena + HEAP_ARENA;
        }
        let a = st.heap_cur;
        st.heap_cur += need;
        a
    };
    if addr != 0 {
        // The size actually mapped, not the one asked for: realloc copies `heap_sizes`
        // bytes into a host buffer, so a 16 GB request must not become a 16 GB copy.
        st.heap_sizes.insert(addr, size.min(ALLOC_MAX));
    }
    addr
}

/// `bytes` written once per run under `key`; its address afterwards.
fn scratch<E: GuestEmu>(uc: &mut E, st: &mut ApiState, key: &'static str, bytes: &[u8]) -> u64 {
    if let Some(&a) = st.scratch.get(key) {
        return a;
    }
    let a = heap_alloc(uc, st, bytes.len() as u64);
    if a != 0 && uc.mem_write(a, bytes).is_ok() {
        st.scratch.insert(key, a);
        return a;
    }
    0
}

fn ansi_z(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

fn wide_z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(|c| c.to_le_bytes())
        .collect()
}

/// A pointer-sized little-endian value (4 or 8 bytes).
fn ptr_bytes(v: u64, is_64: bool) -> Vec<u8> {
    if is_64 {
        v.to_le_bytes().to_vec()
    } else {
        (v as u32).to_le_bytes().to_vec()
    }
}

/// GetWindowsDirectory / GetSystemDirectory: the text when it fits in `cap` characters
/// (returns its length), else the size needed (with the NUL), as Windows does.
fn write_dir<E: GuestEmu>(uc: &mut E, buf: u64, cap: u64, dir: &str, wide: bool) -> u64 {
    let n = dir.len() as u64;
    if buf < 0x10000 || cap <= n {
        return n + 1;
    }
    let bytes = if wide { wide_z(dir) } else { ansi_z(dir) };
    if uc.mem_write(buf, &bytes).is_err() {
        return 0;
    }
    n
}

/// Fake modules (DLLs the emulator does not load): one 64 KB slot each in
/// `[FAKE_MODULE_BASE, FAKE_MODULE_END)`, between the allocation area and the network stubs.
pub const FAKE_MODULE_BASE: u64 = 0x7000_0000;
const FAKE_MODULE_END: u64 = 0x7800_0000;

/// LoadLibrary of a DLL that is not loaded: a page with a minimal PE header (so
/// `cmp word [eax], 'MZ'` holds) at a base of its own, registered under its name
/// so GetModuleHandle finds it and GetProcAddress knows which DLL a function is
/// from. A slot a real DLL already occupies is skipped. 0 when none is left.
fn fake_module<E: GuestEmu>(uc: &mut E, st: &mut ApiState, name: &str) -> u64 {
    let file = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase();
    let file = if file.contains('.') {
        file
    } else {
        format!("{file}.dll")
    };
    let mut base = FAKE_MODULE_BASE
        + st.dll_bases
            .values()
            .filter(|b| (FAKE_MODULE_BASE..FAKE_MODULE_END).contains(*b))
            .count() as u64
            * 0x1_0000;
    while base < FAKE_MODULE_END {
        if uc.mem_map(base, 0x1000).is_ok() {
            let mut hdr = vec![0u8; 0x1000];
            hdr[0..2].copy_from_slice(b"MZ");
            hdr[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
            hdr[0x80..0x84].copy_from_slice(b"PE\0\0");
            let _ = uc.mem_write(base, &hdr);
            st.dll_bases.insert(file, base);
            return base;
        }
        base += 0x1_0000;
    }
    0
}

/// SYSTEM_INFO of a 4-core x86 / x64 machine (4 KB pages, 64 KB granularity).
fn system_info(is_64: bool) -> Vec<u8> {
    let mut s = Vec::with_capacity(48);
    s.extend_from_slice(&(if is_64 { 9u16 } else { 0u16 }).to_le_bytes()); // wProcessorArchitecture
    s.extend_from_slice(&0u16.to_le_bytes());
    s.extend_from_slice(&0x1000u32.to_le_bytes()); // dwPageSize
    if is_64 {
        s.extend_from_slice(&0x1_0000u64.to_le_bytes());
        s.extend_from_slice(&0x7FFF_FFFE_FFFFu64.to_le_bytes());
        s.extend_from_slice(&0xFu64.to_le_bytes()); // dwActiveProcessorMask
    } else {
        s.extend_from_slice(&0x1_0000u32.to_le_bytes());
        s.extend_from_slice(&0x7FFE_FFFFu32.to_le_bytes());
        s.extend_from_slice(&0xFu32.to_le_bytes());
    }
    s.extend_from_slice(&4u32.to_le_bytes()); // dwNumberOfProcessors
    s.extend_from_slice(&(if is_64 { 8664u32 } else { 586u32 }).to_le_bytes()); // dwProcessorType
    s.extend_from_slice(&0x1_0000u32.to_le_bytes()); // dwAllocationGranularity
    s.extend_from_slice(&6u16.to_le_bytes()); // wProcessorLevel
    s.extend_from_slice(&0x9E0Au16.to_le_bytes()); // wProcessorRevision
    s
}

/// Characters of `unit` bytes at `addr`: `count` of them, or up to and with the
/// NUL when `count` is -1 (at most 64K). None when unreadable.
fn read_units<E: GuestEmu>(uc: &E, addr: u64, count: i32, unit: u64) -> Option<Vec<u32>> {
    if addr < 0x10000 {
        return None;
    }
    let max = if count < 0 { 1 << 16 } else { count as u64 };
    let mut out = Vec::new();
    let mut c = [0u8; 2];
    for i in 0..max {
        uc.mem_read(addr + i * unit, &mut c[..unit as usize]).ok()?;
        let v = if unit == 2 {
            u16::from_le_bytes(c) as u32
        } else {
            c[0] as u32
        };
        out.push(v);
        if count < 0 && v == 0 {
            return Some(out);
        }
    }
    (count >= 0).then_some(out)
}

/// The WideCharToMultiByte / MultiByteToWideChar result: with no buffer (`cap` 0)
/// the size needed, else the `unit`-byte characters written (0 when it does not fit).
fn write_units<E: GuestEmu>(uc: &mut E, dst: u64, cap: usize, data: &[u8], unit: usize) -> u64 {
    let n = data.len() / unit;
    if cap == 0 {
        return n as u64;
    }
    if dst < 0x10000 || n > cap || uc.mem_write(dst, data).is_err() {
        return 0;
    }
    n as u64
}

/// The in-memory image of the DLL an emulated path names, read from the system DLL
/// folder the emulator uses for this bitness (only `<Windows>\System32\` /
/// `SysWOW64\` paths, only `.dll`): what NtMapViewOfSection of an image section maps.
fn host_image(path: &str, is_64: bool) -> Option<Vec<u8>> {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    let name = lower.rsplit('\\').next()?.to_string();
    let in_system = lower.starts_with(&SYSTEM_DIR.to_ascii_lowercase())
        || lower.contains("\\syswow64\\")
        || lower.contains("\\system32\\");
    if !in_system || !name.ends_with(".dll") || name.contains("..") {
        return None;
    }
    let mut dirs = vec![crate::unpacker::engine::system_dll_dir_for(is_64)];
    let windows = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| r"C:\Windows".into());
    dirs.push(windows.join(if is_64 { "System32" } else { "SysWOW64" }));
    let data = dirs
        .iter()
        .find_map(|d| std::fs::read(d.join(&name)).ok())?;
    let (_, _, opt, sections) = crate::unpacker::engine::parse_pe_bytes(&data).ok()?;
    if (opt.magic == 0x20b) != is_64 {
        return None;
    }
    let size = crate::unpacker::engine::get_virtual_memory_size(&sections);
    Some(crate::unpacker::engine::get_memory_mapped_image(
        &data,
        &sections,
        size,
        opt.size_of_headers,
    ))
}

/// printf into `buf` (at most `count` units with the NUL, at most `max` characters),
/// arguments read one by one from the `va_list` at `va`. Returns the characters
/// written, or -1 when it did not fit (as the `_s` / `n` variants do).
#[allow(clippy::too_many_arguments)]
fn vformat_into<E: GuestEmu>(
    uc: &mut E,
    is_64: bool,
    buf: u64,
    count: u64,
    max: u64,
    fmt: u64,
    va: u64,
    wide: bool,
) -> u64 {
    let unit = if wide { 2 } else { 1 };
    let Some(fmt) = read_units(uc, fmt, -1, unit) else {
        return u64::MAX;
    };
    let mut slot = 0u64;
    let step = if is_64 { 8 } else { 4 };
    let mut next = |uc: &E, size: u64| -> u64 {
        let mut b = [0u8; 8];
        let n = if is_64 { 8 } else { size.max(4) };
        let _ = uc.mem_read(va + slot, &mut b[..n as usize]);
        slot += if is_64 { step } else { n };
        u64::from_le_bytes(b)
    };
    let text = format_c(uc, &fmt, &mut next, wide, is_64);
    let mut out: Vec<u32> = text.chars().map(|c| c as u32).collect();
    if max != u64::MAX {
        out.truncate(max as usize);
    }
    let fits = (out.len() as u64) < count;
    if !fits {
        out.truncate(count.saturating_sub(1) as usize);
    }
    out.push(0);
    if buf >= 0x10000 && count > 0 {
        let bytes: Vec<u8> = out
            .iter()
            .flat_map(|&c| {
                if wide {
                    (c as u16).to_le_bytes().to_vec()
                } else {
                    vec![c as u8]
                }
            })
            .collect();
        let _ = uc.mem_write(buf, &bytes);
    }
    if fits {
        (out.len() - 1) as u64
    } else {
        u64::MAX
    }
}

/// C printf formatting: flags `-+ 0#`, width and precision (`*` too), length
/// modifiers `h l ll z j t I I32 I64 w`, conversions `d i u x X o c s S p f e g %`.
/// `%s` is the format's own width (`%S` the other one); `%ls` / `%ws` wide, `%hs` narrow.
fn format_c<E: GuestEmu>(
    uc: &E,
    fmt: &[u32],
    next: &mut dyn FnMut(&E, u64) -> u64,
    wide_fmt: bool,
    is_64: bool,
) -> String {
    let mut out = String::new();
    let ch = |i: usize| fmt.get(i).and_then(|&c| char::from_u32(c)).unwrap_or('\0');
    let mut i = 0;
    while i + 1 < fmt.len() || (i < fmt.len() && fmt[i] != 0) {
        let c = ch(i);
        if c == '\0' {
            break;
        }
        if c != '%' {
            out.push(c);
            i += 1;
            continue;
        }
        i += 1;
        if ch(i) == '%' {
            out.push('%');
            i += 1;
            continue;
        }
        let (mut left, mut zero, mut plus, mut space, mut alt) =
            (false, false, false, false, false);
        loop {
            match ch(i) {
                '-' => left = true,
                '0' => zero = true,
                '+' => plus = true,
                ' ' => space = true,
                '#' => alt = true,
                _ => break,
            }
            i += 1;
        }
        let num =
            |i: &mut usize, next: &mut dyn FnMut(&E, u64) -> u64| -> Option<usize> {
                if ch(*i) == '*' {
                    *i += 1;
                    return Some(next(uc, 4) as i32 as i64 as usize);
                }
                let start = *i;
                while ch(*i).is_ascii_digit() {
                    *i += 1;
                }
                (*i > start).then(|| {
                    fmt[start..*i]
                        .iter()
                        .fold(0usize, |a, &d| a * 10 + (d - '0' as u32) as usize)
                })
            };
        let width = num(&mut i, next).unwrap_or(0).min(4096);
        let prec = if ch(i) == '.' {
            i += 1;
            Some(num(&mut i, next).unwrap_or(0).min(4096))
        } else {
            None
        };
        // Length modifier.
        let mut size = 4u64;
        let mut wide_arg: Option<bool> = None;
        loop {
            match ch(i) {
                'h' => wide_arg = Some(false),
                'l' | 'w' => {
                    wide_arg = Some(true);
                    if ch(i + 1) == 'l' {
                        size = 8;
                        i += 1;
                    } else if !is_64 {
                        size = 4;
                    }
                }
                'z' | 'j' | 't' => size = if is_64 { 8 } else { 4 },
                'I' => {
                    if ch(i + 1) == '6' && ch(i + 2) == '4' {
                        size = 8;
                        i += 2;
                    } else if ch(i + 1) == '3' && ch(i + 2) == '2' {
                        size = 4;
                        i += 2;
                    } else {
                        size = if is_64 { 8 } else { 4 };
                    }
                }
                'L' | 'q' => size = 8,
                _ => break,
            }
            i += 1;
        }
        let conv = ch(i);
        i += 1;
        let pad = |s: String, numeric: bool| -> String {
            let n = s.chars().count();
            if n >= width {
                return s;
            }
            let fill = width - n;
            if left {
                format!("{s}{}", " ".repeat(fill))
            } else if zero && numeric {
                let (sign, digits) = if s.starts_with(['-', '+', ' ']) {
                    s.split_at(1)
                } else {
                    ("", s.as_str())
                };
                format!("{sign}{}{digits}", "0".repeat(fill))
            } else {
                format!("{}{s}", " ".repeat(fill))
            }
        };
        let piece = match conv {
            'd' | 'i' => {
                let v = next(uc, size);
                let v = if size == 8 {
                    v as i64
                } else {
                    v as u32 as i32 as i64
                };
                let mut s = v.unsigned_abs().to_string();
                if let Some(p) = prec {
                    s = format!("{s:0>p$}");
                }
                let sign = if v < 0 {
                    "-"
                } else if plus {
                    "+"
                } else if space {
                    " "
                } else {
                    ""
                };
                pad(format!("{sign}{s}"), prec.is_none())
            }
            'u' | 'x' | 'X' | 'o' => {
                let v = next(uc, size);
                let v = if size == 8 { v } else { v as u32 as u64 };
                let mut s = match conv {
                    'u' => v.to_string(),
                    'x' => format!("{v:x}"),
                    'X' => format!("{v:X}"),
                    _ => format!("{v:o}"),
                };
                if let Some(p) = prec {
                    s = format!("{s:0>p$}");
                }
                if alt && v != 0 && conv != 'u' {
                    s = format!(
                        "{}{s}",
                        if conv == 'o' {
                            "0"
                        } else if conv == 'x' {
                            "0x"
                        } else {
                            "0X"
                        }
                    );
                }
                pad(s, prec.is_none())
            }
            'p' => {
                let v = next(uc, if is_64 { 8 } else { 4 });
                pad(
                    if is_64 {
                        format!("{v:016X}")
                    } else {
                        format!("{v:08X}")
                    },
                    false,
                )
            }
            'c' | 'C' => {
                let v = next(uc, 4) as u32;
                pad(
                    char::from_u32(if wide_arg == Some(true) || conv == 'C' {
                        v & 0xFFFF
                    } else {
                        v & 0xFF
                    })
                    .unwrap_or('?')
                    .to_string(),
                    false,
                )
            }
            's' | 'S' => {
                let p = next(uc, if is_64 { 8 } else { 4 });
                // %s has the format's width, %S the other one; h / l / w override.
                let wide = wide_arg.unwrap_or(if conv == 's' { wide_fmt } else { !wide_fmt });
                let mut s = if p < 0x10000 {
                    "(null)".to_string()
                } else if wide {
                    read_wide_string(uc, p, 4096).unwrap_or_default()
                } else {
                    read_ansi_string(uc, p, 4096).unwrap_or_default()
                };
                if let Some(pr) = prec {
                    s = s.chars().take(pr).collect();
                }
                pad(s, false)
            }
            'f' | 'F' | 'e' | 'E' | 'g' | 'G' => {
                let v = f64::from_bits(next(uc, 8));
                let p = prec.unwrap_or(6);
                let s = match conv {
                    'e' => format!("{v:.p$e}"),
                    'E' => format!("{v:.p$E}"),
                    'g' | 'G' => format!("{v}"),
                    _ => format!("{v:.p$}"),
                };
                pad(if plus && v >= 0.0 { format!("+{s}") } else { s }, true)
            }
            'n' => {
                let _ = next(uc, if is_64 { 8 } else { 4 });
                String::new()
            }
            _ => String::new(),
        };
        out.push_str(&piece);
        if out.len() > 1 << 16 {
            break;
        }
    }
    out
}

/// Bytes one emulated memcpy / memset / memcmp may touch.
const CRT_MAX: u64 = 16 << 20;

fn arg(args: &[u64], i: usize) -> u64 {
    args.get(i).copied().unwrap_or(0)
}

/// strcmp-style result: -1, 0 or 1 (as the int in EAX / RAX).
fn ordering(o: std::cmp::Ordering) -> u64 {
    match o {
        std::cmp::Ordering::Less => (-1i64) as u64,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

/// lstrcpy(n): copies at most `max` characters of the NUL-terminated `src` (the last one
/// becomes the NUL), units of 1 or 2 bytes. Returns `dst`, or 0 when it cannot.
fn copy_z<E: GuestEmu>(uc: &mut E, dst: u64, src: u64, max: u64, unit: u64) -> u64 {
    if dst < 0x10000 || src < 0x10000 || max == 0 {
        return 0;
    }
    let mut c = [0u8; 2];
    for i in 0..max.min(1 << 16) {
        let last = i + 1 == max;
        let ch = if last
            || uc
                .mem_read(src + i * unit, &mut c[..unit as usize])
                .is_err()
        {
            [0, 0]
        } else {
            c
        };
        if uc.mem_write(dst + i * unit, &ch[..unit as usize]).is_err() {
            return 0;
        }
        if ch[..unit as usize].iter().all(|&b| b == 0) {
            break;
        }
    }
    dst
}

/// Executes stub emulation logic for a resolved Windows API.
/// Makes `[target, target + len)` readable, writable and executable for a
/// VirtualAlloc at a given address: unmapped pages are mapped and mapped ones get the
/// protection, each as runs of consecutive pages (one mem_map / mem_protect per run).
/// A page at a time made a 64 MB request 16384 calls; every protect splits the emulator's
/// regions, so a sample calling VirtualAlloc again and again over its own image spent
/// minutes inside the API hook, where the run's time limit cannot stop it. False when
/// a run cannot be mapped.
fn map_pages_at<E: GuestEmu>(uc: &mut E, target: u64, len: u64) -> bool {
    // (start, mapped) of the run being collected.
    let mut run: Option<(u64, bool)> = None;
    for offset in (0..len).step_by(0x1000).chain(std::iter::once(len)) {
        let page_addr = target.saturating_add(offset);
        let mapped = if offset < len {
            let mut test = [0u8; 1];
            Some(uc.mem_read(page_addr, &mut test).is_ok())
        } else {
            None // end: close the last run
        };
        if let Some((start, was_mapped)) = run {
            if mapped == Some(was_mapped) {
                continue;
            }
            let run_len = page_addr - start;
            if was_mapped {
                let _ = uc.mem_protect(start, run_len);
            } else if uc.mem_map(start, run_len).is_err() {
                return false;
            }
        }
        run = mapped.map(|m| (page_addr, m));
    }
    true
}

pub fn handle_api_call<E: GuestEmu>(
    uc: &mut E,
    api_name: &str,
    args: &[u64],
    api_state: &mut ApiState,
    dllname_to_functionlist: &mut HashMap<String, Vec<(String, u64)>>,
) -> u64 {
    let mut norm = normalize_api_name_cow(api_name);
    // ZwX and NtX are the same function.
    if let Some(rest) = norm.strip_prefix("zw").map(str::to_string) {
        norm = std::borrow::Cow::Owned(format!("nt{rest}"));
    }

    match &*norm {
        // --- Native API (also reached through `syscall`): NTSTATUS results ---
        "ntallocatevirtualmemory" | "ntallocatevirtualmemoryex" => {
            // (process, *base, zero_bits, *size, type, protect)
            let (base_p, size_p) = (arg(args, 1), arg(args, 3));
            let read = |uc: &E, p: u64| -> Option<u64> {
                let mut b = [0u8; 8];
                (p >= 0x10000 && uc.mem_read(p, &mut b).is_ok()).then(|| u64::from_le_bytes(b))
            };
            let (Some(want), Some(size)) = (read(uc, base_p), read(uc, size_p)) else {
                return 0xC000_000D;
            };
            let got = handle_api_call(
                uc,
                "VirtualAlloc",
                &[want, size, arg(args, 4), arg(args, 5)],
                api_state,
                dllname_to_functionlist,
            );
            if got == 0 {
                return 0xC000_0017; // STATUS_NO_MEMORY
            }
            let _ = uc.mem_write(base_p, &got.to_le_bytes());
            let _ = uc.mem_write(size_p, &((size.max(1) + 0xFFF) & !0xFFF).to_le_bytes());
            0
        }
        // NtCreateSection(*handle, access, attributes, *max_size, protect, allocation, file)
        "ntcreatesection" | "ntcreatesectionex" => {
            let (handle_p, size_p, alloc, file) =
                (arg(args, 0), arg(args, 3), arg(args, 5), arg(args, 6));
            let path = api_state.file_handles.get(&file).map(|(p, _)| p.clone());
            let mut size = 0u64;
            if size_p >= 0x10000 {
                let mut b = [0u8; 8];
                if uc.mem_read(size_p, &mut b).is_ok() {
                    size = u64::from_le_bytes(b);
                }
            }
            let h = api_state.next_file_handle;
            api_state.next_file_handle = h.wrapping_add(4);
            api_state
                .sections
                .insert(h, (path, size, alloc & 0x0100_0000 != 0));
            if handle_p >= 0x10000 {
                let _ = uc.mem_write(
                    handle_p,
                    &h.to_le_bytes()[..if api_state.is_64 { 8 } else { 4 }],
                );
            }
            0
        }
        // NtMapViewOfSection(section, process, *base, zero_bits, commit, *offset, *view_size, ...):
        // an image section of a system DLL is its real image (headers and sections at
        // their RVAs, as the loader lays it out), anything else zeroed memory.
        "ntmapviewofsection" | "ntmapviewofsectionex" => {
            let (section, base_p, view_p) = (arg(args, 0), arg(args, 2), arg(args, 6));
            let Some((path, size, image)) = api_state.sections.get(&section).cloned() else {
                return 0xC000_0008;
            }; // STATUS_INVALID_HANDLE
            let ptr = if api_state.is_64 { 8 } else { 4 };
            if let Some(&(at, len)) = api_state.section_views.get(&section) {
                if base_p >= 0x10000 {
                    let _ = uc.mem_write(base_p, &at.to_le_bytes()[..ptr]);
                }
                if view_p >= 0x10000 {
                    let _ = uc.mem_write(view_p, &len.to_le_bytes()[..ptr]);
                }
                return 0;
            }
            let content = if image {
                path.as_deref().and_then(|p| host_image(p, api_state.is_64))
            } else {
                None
            };
            let len = content
                .as_ref()
                .map_or(size, |c| c.len() as u64)
                .max(0x1000);
            let mut want = 0u64;
            if base_p >= 0x10000 {
                let mut b = [0u8; 8];
                if uc.mem_read(base_p, &mut b).is_ok() {
                    want = u64::from_le_bytes(b);
                }
            }
            let at = handle_api_call(
                uc,
                "VirtualAlloc",
                &[want, len, 0x3000, 0x40],
                api_state,
                dllname_to_functionlist,
            );
            if at == 0 {
                return 0xC000_0017; // STATUS_NO_MEMORY
            }
            if let Some(c) = &content {
                let _ = uc.mem_write(at, c);
            }
            api_state
                .section_views
                .insert(section, (at, (len + 0xFFF) & !0xFFF));
            if base_p >= 0x10000 {
                let _ = uc.mem_write(base_p, &at.to_le_bytes()[..ptr]);
            }
            if view_p >= 0x10000 {
                let _ = uc.mem_write(view_p, &((len + 0xFFF) & !0xFFF).to_le_bytes()[..ptr]);
            }
            0
        }
        "ntunmapviewofsection" | "ntunmapviewofsectionex" => 0,
        // Toolhelp module walk (CreateToolhelp32Snapshot(TH32CS_SNAPMODULE)): one
        // entry, the emulated module itself. An empty snapshot made the shellcode
        // injector stop before it touched its payload.
        // Directory paths a dropper builds its target path from: the buffer holds the
        // string, not just the length in the return value (0 made the injector quit).
        "getsystemdirectorya" | "getsystemdirectoryw" | "getwindowsdirectorya"
        | "getwindowsdirectoryw" => {
            let wide = norm.ends_with('w');
            let s = if norm.starts_with("getsystemdirectory") {
                "C:\\Windows\\System32"
            } else {
                "C:\\Windows"
            };
            let (buf, cap) = (arg(args, 0), arg(args, 1) as usize);
            let out = if wide { wide_z(s) } else { ansi_z(s) };
            if buf >= 0x10000 && cap.saturating_mul(if wide { 2 } else { 1 }) >= out.len() {
                let _ = uc.mem_write(buf, &out);
            }
            s.len() as u64
        }
        "getdiskfreespaceexa" | "getdiskfreespaceexw" => {
            // (path, *free_avail, *total, *total_free): a roomy disk, so the
            // free-space check does not read as a sandbox.
            for slot in [1usize, 2, 3] {
                let p = arg(args, slot);
                if p >= 0x10000 {
                    let _ = uc.mem_write(p, &1_000_000_000_000u64.to_le_bytes());
                }
            }
            1
        }
        // CharUpperBuffA/W, CharLowerBuffA/W: the buffer is cased in place and the
        // length comes back. Without it (the generic stub returns 0) the caller
        // retried in a loop and pinned a whole emulation at its time cap.
        "charupperbuffa" | "charlowerbuffa" | "charupperbuffw" | "charlowerbuffw" => {
            let wide = norm.ends_with('w');
            let upper = norm.starts_with("charupper");
            let buf = arg(args, 0);
            let count = arg(args, 1).min(0x10000) as usize;
            if buf >= 0x10000 && count > 0 {
                let unit = if wide { 2 } else { 1 };
                if let Ok(mut b) = uc.mem_read_vec(buf, count * unit) {
                    if wide {
                        for i in (0..b.len() - 1).step_by(2) {
                            let c = u16::from_le_bytes([b[i], b[i + 1]]);
                            let t = if upper {
                                if (0x61..=0x7a).contains(&c) { c - 0x20 } else { c }
                            } else if (0x41..=0x5a).contains(&c) {
                                c + 0x20
                            } else {
                                c
                            };
                            b[i..i + 2].copy_from_slice(&t.to_le_bytes());
                        }
                    } else {
                        for x in b.iter_mut() {
                            *x = if upper {
                                if (0x61..=0x7a).contains(x) { *x - 0x20 } else { *x }
                            } else if (0x41..=0x5a).contains(x) {
                                *x + 0x20
                            } else {
                                *x
                            };
                        }
                    }
                    let _ = uc.mem_write(buf, &b);
                }
            }
            count as u64
        }
        // A fresh snapshot restarts the module walk.
        "createtoolhelp32snapshot" => {
            api_state.toolhelp_index = 0;
            0x1300
        }
        "module32firstw" | "module32nextw" => {
            let p = arg(args, 1);
            if p < 0x10000 {
                return 0;
            }
            // The same list the PEB's LDR carries: the image, then ntdll,
            // kernel32, kernelbase, then whichever fake DLLs were loaded.
            let mut list: Vec<(String, u64)> = vec![(
                api_state
                    .self_path
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or("sample.exe")
                    .to_string(),
                api_state.image_base,
            )];
            for want in ["ntdll.dll", "kernel32.dll", "kernelbase.dll"] {
                if let Some(&b) = api_state
                    .dll_bases
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(want))
                    .map(|(_, v)| v)
                {
                    list.push((want.to_string(), b));
                }
            }
            let mut rest: Vec<(String, u64)> = api_state
                .dll_bases
                .iter()
                .filter(|(n, _)| {
                    !["ntdll.dll", "kernel32.dll", "kernelbase.dll"]
                        .iter()
                        .any(|w| n.eq_ignore_ascii_case(w))
                })
                .map(|(n, &b)| (n.clone(), b))
                .collect();
            rest.sort_by_key(|(_, b)| *b);
            list.extend(rest);
            let idx = if norm.starts_with("module32next") {
                api_state.toolhelp_index
            } else {
                0
            };
            let Some((mod_name, mod_base)) = list.get(idx).cloned() else {
                return 0;
            };
            api_state.toolhelp_index = idx + 1;
            let is_64 = api_state.is_64;
            // MODULEENTRY32W: 1080 bytes on x64, 1064 on x86.
            let (entry_size, base_off, size_off, hmod_off, mod_off, path_off) = if is_64 {
                (1080usize, 24usize, 32usize, 40usize, 48usize, 560usize)
            } else {
                (1064usize, 20usize, 24usize, 28usize, 32usize, 544usize)
            };
            // SizeOfImage out of the emulated image's own headers.
            let mut image_size = 0x100000u64;
            if mod_base == api_state.image_base {
                if let Some(e) = api_state
                    .sample_data
                    .get(0x3c..0x40)
                    .and_then(|b| b.try_into().ok())
                    .map(u32::from_le_bytes)
                    .map(|v| v as usize)
                {
                    if let Some(b) = api_state.sample_data.get(e + 80..e + 84) {
                        image_size = u32::from_le_bytes(b.try_into().unwrap()) as u64;
                    }
                }
            }
            let mut buf = vec![0u8; entry_size];
            buf[0..4].copy_from_slice(&(entry_size as u32).to_le_bytes());
            buf[4..8].copy_from_slice(&1u32.to_le_bytes());
            // The pid CreateToolhelp32Snapshot was asked for (0x4d2 = 1234 when it
            // was the emulator's own: the snapshot carries no pid of its own).
            buf[8..12].copy_from_slice(&0x4d2u32.to_le_bytes());
            buf[12..16].copy_from_slice(&1u32.to_le_bytes());
            buf[16..20].copy_from_slice(&1u32.to_le_bytes());
            let base = mod_base;
            let ptr_bytes = if is_64 { 8 } else { 4 };
            buf[base_off..base_off + ptr_bytes]
                .copy_from_slice(&base.to_le_bytes()[..ptr_bytes]);
            buf[size_off..size_off + 4].copy_from_slice(&(image_size as u32).to_le_bytes());
            buf[hmod_off..hmod_off + ptr_bytes]
                .copy_from_slice(&base.to_le_bytes()[..ptr_bytes]);
            let path = if base == api_state.image_base {
                api_state.self_path.clone()
            } else {
                format!("C:\\Windows\\System32\\{mod_name}")
            };
            for (off, s) in [(mod_off, &mod_name), (path_off, &path)] {
                let room = entry_size.saturating_sub(off) / 2;
                for (i, c) in s.encode_utf16().take(room - 1).enumerate() {
                    buf[off + i * 2..off + i * 2 + 2].copy_from_slice(&c.to_le_bytes());
                }
            }
            if uc.mem_write(p, &buf).is_err() {
                return 0;
            }
            1
        }
        // --- printf family reading a va_list (UCRT and msvcrt) ---
        // UCRT: (options, buffer, count, [max_count,] format, locale, va_list)
        "stdio_common_vsprintf"
        | "stdio_common_vsprintf_s"
        | "stdio_common_vsnprintf_s"
        | "stdio_common_vswprintf"
        | "stdio_common_vswprintf_s"
        | "stdio_common_vsnwprintf_s" => {
            let wide = norm.contains("vsw") || norm.contains("vsnw");
            let has_max = norm.contains("vsnprintf_s") || norm.contains("vsnwprintf_s");
            let (buf, count) = (arg(args, 1), arg(args, 2));
            let (fmt, va) = if has_max {
                (arg(args, 4), arg(args, 6))
            } else {
                (arg(args, 3), arg(args, 5))
            };
            let max = if has_max { arg(args, 3) } else { u64::MAX };
            vformat_into(uc, api_state.is_64, buf, count, max, fmt, va, wide)
        }
        // msvcrt: vsprintf(buffer, format, va_list), _vsnprintf(buffer, count, format, va_list)
        "vsprintf" | "vswprintf" => {
            let wide = norm.starts_with("vsw");
            vformat_into(
                uc,
                api_state.is_64,
                arg(args, 0),
                u64::MAX,
                u64::MAX,
                arg(args, 1),
                arg(args, 2),
                wide,
            )
        }
        "vsnprintf" | "vsnwprintf" => {
            let wide = norm.starts_with("vsnw");
            vformat_into(
                uc,
                api_state.is_64,
                arg(args, 0),
                arg(args, 1),
                u64::MAX,
                arg(args, 2),
                arg(args, 3),
                wide,
            )
        }
        "ntprotectvirtualmemory" => {
            // (process, *base, *size, new_protect, *old_protect)
            let old_p = arg(args, 4);
            if old_p >= 0x10000 {
                let _ = uc.mem_write(old_p, &0x04u32.to_le_bytes()); // PAGE_READWRITE
            }
            0
        }
        "ntfreevirtualmemory"
        | "ntdelayexecution"
        | "ntclose"
        | "ntsetinformationthread"
        | "ntsetinformationprocess"
        | "ntflushinstructioncache"
        | "nttestalert"
        | "ntyieldexecution" => 0,
        "ntwritevirtualmemory" | "ntreadvirtualmemory" => {
            // (process, address, buffer, size, *done) in this process
            let (at, buf, n, done) = (
                arg(args, 1),
                arg(args, 2),
                arg(args, 3).min(CRT_MAX),
                arg(args, 4),
            );
            let (src, dst) = if norm == "ntwritevirtualmemory" {
                (buf, at)
            } else {
                (at, buf)
            };
            let Ok(b) = uc.mem_read_vec(src, n as usize) else {
                return 0xC000_0005;
            };
            if uc.mem_write(dst, &b).is_err() {
                return 0xC000_0005; // STATUS_ACCESS_VIOLATION
            }
            if done >= 0x10000 {
                let _ = uc.mem_write(done, &n.to_le_bytes());
            }
            0
        }
        "ntqueryvolumeinformationfile" => {
            // Roomy NTFS volume: free-space answers must not read as a tiny
            // sandbox disk (loaders bail out when they do).
            let (class, buf, len, ret_p) = (
                arg(args, 1),
                arg(args, 2),
                arg(args, 3) as usize,
                arg(args, 4),
            );
            let total_units: u64 = 2_000_000_000_000 / 4096;
            let free_units: u64 = 900_000_000_000 / 4096;
            let mut out: Vec<u8> = Vec::new();
            match class {
                7 => {
                    // FileFsFullSizeInformation
                    out.extend_from_slice(&total_units.to_le_bytes());
                    out.extend_from_slice(&free_units.to_le_bytes());
                    out.extend_from_slice(&free_units.to_le_bytes());
                    out.extend_from_slice(&8u32.to_le_bytes());
                    out.extend_from_slice(&512u32.to_le_bytes());
                }
                3 => {
                    // FileFsSizeInformation
                    out.extend_from_slice(&total_units.to_le_bytes());
                    out.extend_from_slice(&free_units.to_le_bytes());
                    out.extend_from_slice(&8u32.to_le_bytes());
                    out.extend_from_slice(&512u32.to_le_bytes());
                }
                4 => {
                    // FileFsDeviceInformation: fixed disk
                    out.extend_from_slice(&7u32.to_le_bytes());
                    out.extend_from_slice(&0u32.to_le_bytes());
                }
                5 => {
                    // FileFsAttributeInformation: NTFS defaults
                    out.extend_from_slice(&0x1800u32.to_le_bytes());
                    out.extend_from_slice(&255i32.to_le_bytes());
                    out.extend_from_slice(&8u32.to_le_bytes());
                    for c in "NTFS".encode_utf16() {
                        out.extend_from_slice(&c.to_le_bytes());
                    }
                }
                1 => {
                    // FileFsVolumeInformation
                    out.extend_from_slice(&0i64.to_le_bytes());
                    out.extend_from_slice(&0x1234_ABCDu32.to_le_bytes());
                    out.extend_from_slice(&0u32.to_le_bytes());
                    out.push(0);
                }
                _ => {}
            }
            let written = out.len() as u32;
            if buf >= 0x10000 && len > 0 {
                out.resize(len, 0);
                let _ = uc.mem_write(buf, &out[..len.min(out.len())]);
            }
            if ret_p >= 0x10000 {
                let _ = uc.mem_write(ret_p, &written.to_le_bytes());
            }
            0
        }
        "ntqueryinformationprocess" => {
            // Zeroed answers (no debug port/handle), except ProcessDebugFlags
            // (31): there 0 reads as "a debugger is present", so report 1.
            let class = arg(args, 1);
            if class == 30 {
                return 0xC000_0225; // STATUS_NOT_FOUND: no debug object
            }
            let (buf, len, ret_p) = (arg(args, 2), arg(args, 3), arg(args, 4));
            let n = len.min(0x10000);
            if buf >= 0x10000 && n > 0 {
                let mut out = vec![0u8; n as usize];
                if class == 31 {
                    let k = 4.min(out.len());
                    out[..k].copy_from_slice(&1u32.to_le_bytes()[..k]);
                }
                let _ = uc.mem_write(buf, &out);
            }
            if ret_p >= 0x10000 {
                let _ = uc.mem_write(ret_p, &(n as u32).to_le_bytes());
            }
            0
        }
        "ntqueryinformationthread" | "ntquerysysteminformation" => {
            // Zeroed answers: no debug port, no debugger, nothing found.
            let (buf, len, ret_p) = if norm == "ntquerysysteminformation" {
                (arg(args, 1), arg(args, 2), arg(args, 3))
            } else {
                (arg(args, 2), arg(args, 3), arg(args, 4))
            };
            let n = len.min(0x10000);
            if buf >= 0x10000 && n > 0 {
                let _ = uc.mem_write(buf, &vec![0u8; n as usize]);
            }
            if ret_p >= 0x10000 {
                let _ = uc.mem_write(ret_p, &(n as u32).to_le_bytes());
            }
            0
        }
        "ntcreatethreadex" => {
            // The thread is not run; its handle is given.
            let h = arg(args, 0);
            if h >= 0x10000 {
                let _ = uc.mem_write(h, &0x2000u64.to_le_bytes());
            }
            0
        }
        // --- File APIs ---
        "createfilea" | "createfilew" => {
            let handle = api_state.next_file_handle;
            api_state.next_file_handle = api_state.next_file_handle.wrapping_add(4);

            let path_arg = args.get(0).copied().unwrap_or(0);
            let path = if norm.ends_with('w') {
                read_wide_string(uc, path_arg, 512)
            } else {
                read_ansi_string(uc, path_arg, 512)
            };

            let desired_access = args.get(1).copied().unwrap_or(0);
            let creation_disposition = args.get(4).copied().unwrap_or(0);
            // GENERIC_WRITE = 0x40000000, FILE_WRITE_DATA = 0x2, CREATE_NEW = 1, CREATE_ALWAYS = 2, TRUNCATE_EXISTING = 5
            let is_write = (desired_access & 0x40000002 != 0)
                || (creation_disposition == 1
                    || creation_disposition == 2
                    || creation_disposition == 5);

            if let Some(p) = path {
                if api_state.is_self_path(&p) {
                    api_state.file_positions.insert(handle, 0);
                }
                api_state.file_handles.insert(handle, (p, is_write));
            }

            handle
        }
        "readfile" => {
            let handle = args.get(0).copied().unwrap_or(0);
            let buf_addr = args.get(1).copied().unwrap_or(0);
            let to_read = args.get(2).copied().unwrap_or(0) as u32;
            let read_ptr = args.get(3).copied().unwrap_or(0);

            if api_state.is_self_handle(handle) {
                // Self-reading loader: serve the actual sample bytes (overlay
                // included) from the tracked file position.
                let pos = *api_state.file_positions.get(&handle).unwrap_or(&0);
                let data = &api_state.sample_data;
                let start = (pos as usize).min(data.len());
                let n = (to_read as usize).min(data.len() - start);
                if buf_addr >= 0x10000 && n > 0 {
                    let _ = uc.mem_write(buf_addr, &data[start..start + n]);
                }
                api_state.file_positions.insert(handle, pos + n as u64);
                if read_ptr >= 0x10000 {
                    let _ = uc.mem_write(read_ptr, &(n as u32).to_le_bytes());
                }
                return 1;
            }

            if buf_addr != 0 && to_read > 0 {
                let zero_len = (to_read as usize).min(65536);
                let zeros = vec![0u8; zero_len];
                let _ = uc.mem_write(buf_addr, &zeros);
            }
            if read_ptr >= 0x10000 {
                let _ = uc.mem_write(read_ptr, &to_read.to_le_bytes());
            }
            1 // TRUE
        }
        "writefile" => {
            let to_write = args.get(2).copied().unwrap_or(0) as u32;
            let written_ptr = args.get(3).copied().unwrap_or(0);

            if written_ptr >= 0x10000 {
                let _ = uc.mem_write(written_ptr, &to_write.to_le_bytes());
            }
            1 // TRUE
        }
        "findfirstfilea" => {
            let find_handle = api_state.next_file_handle;
            api_state.next_file_handle = api_state.next_file_handle.wrapping_add(4);
            api_state.find_handles.insert(find_handle, 0);

            let find_data_ptr = args.get(1).copied().unwrap_or(0);
            if find_data_ptr >= 0x10000 {
                let _ = write_fake_find_data_a(uc, find_data_ptr, "sample_1.dll");
            }
            find_handle
        }
        "findfirstfilew" => {
            let find_handle = api_state.next_file_handle;
            api_state.next_file_handle = api_state.next_file_handle.wrapping_add(4);
            api_state.find_handles.insert(find_handle, 0);

            let find_data_ptr = args.get(1).copied().unwrap_or(0);
            if find_data_ptr >= 0x10000 {
                let _ = write_fake_find_data_w(uc, find_data_ptr, "sample_1.dll");
            }
            find_handle
        }
        "findnextfilea" => {
            let find_handle = args.get(0).copied().unwrap_or(0);
            let find_data_ptr = args.get(1).copied().unwrap_or(0);
            let count = api_state.find_handles.entry(find_handle).or_insert(0);
            *count += 1;

            if *count == 1 {
                if find_data_ptr >= 0x10000 {
                    let _ = write_fake_find_data_a(uc, find_data_ptr, "sample_2.dat");
                }
                1 // TRUE: second file found
            } else {
                0 // FALSE: ERROR_NO_MORE_FILES (cleanly terminates search loop)
            }
        }
        "findnextfilew" => {
            let find_handle = args.get(0).copied().unwrap_or(0);
            let find_data_ptr = args.get(1).copied().unwrap_or(0);
            let count = api_state.find_handles.entry(find_handle).or_insert(0);
            *count += 1;

            if *count == 1 {
                if find_data_ptr >= 0x10000 {
                    let _ = write_fake_find_data_w(uc, find_data_ptr, "sample_2.dat");
                }
                1 // TRUE: second file found
            } else {
                0 // FALSE: ERROR_NO_MORE_FILES (cleanly terminates search loop)
            }
        }
        "findclose" => {
            let find_handle = args.get(0).copied().unwrap_or(0);
            api_state.find_handles.remove(&find_handle);
            1
        }
        "movefileexw" | "movefileexa" | "movefilew" | "movefilea" | "deletefilew"
        | "deletefilea" | "copyfilew" | "copyfilea" | "copyfileexw" | "copyfileexa"
        | "closehandle" => 1,
        "getfileattributesw" | "getfileattributesa" => 0x80, // FILE_ATTRIBUTE_NORMAL
        "getdiskfreespaceexw" | "getdiskfreespaceexa" => {
            // A roomy volume: loaders that bail when free space looks tiny
            // (a sandbox tell) must not trip on the emulator's zeroed answers.
            for (i, v) in [(1usize, 900_000_000_000u64), (2, 2_000_000_000_000), (3, 900_000_000_000)] {
                if let Some(p) = args.get(i).copied().filter(|&p| p >= 0x10000) {
                    let _ = uc.mem_write(p, &v.to_le_bytes());
                }
            }
            1
        }
        "getdiskfreespacew" | "getdiskfreespacea" => {
            for (i, v) in [(1usize, 8u32), (2, 512), (3, 10_000_000), (4, 20_000_000)] {
                if let Some(p) = args.get(i).copied().filter(|&p| p >= 0x10000) {
                    let _ = uc.mem_write(p, &v.to_le_bytes());
                }
            }
            1
        }
        "getfilesize" => {
            let h = args.get(0).copied().unwrap_or(0);
            if api_state.is_self_handle(h) {
                let size = api_state.sample_data.len() as u64;
                if let Some(high_p) = args.get(1).copied().filter(|&p| p >= 0x10000) {
                    let _ = uc.mem_write(high_p, &((size >> 32) as u32).to_le_bytes());
                }
                size & 0xFFFF_FFFF
            } else {
                1024
            }
        }
        "getfilesizeex" => {
            let h = args.get(0).copied().unwrap_or(0);
            let size = if api_state.is_self_handle(h) {
                api_state.sample_data.len() as u64
            } else {
                1024
            };
            if let Some(p) = args.get(1).copied().filter(|&p| p >= 0x10000) {
                let _ = uc.mem_write(p, &size.to_le_bytes());
            }
            1
        }
        "setfilepointer" => {
            let h = args.get(0).copied().unwrap_or(0);
            if !api_state.is_self_handle(h) {
                0
            } else {
                let low = args.get(1).copied().unwrap_or(0) as u32;
                let high_p = args.get(2).copied().unwrap_or(0);
                let high = if high_p >= 0x10000 {
                    let mut b = [0u8; 4];
                    if uc.mem_read(high_p, &mut b).is_ok() {
                        i32::from_le_bytes(b) as i64
                    } else {
                        0
                    }
                } else {
                    0
                };
                let dist = (((high as u64) << 32) | u64::from(low)) as i64;
                let method = args.get(3).copied().unwrap_or(0);
                let cur = *api_state.file_positions.get(&h).unwrap_or(&0) as i64;
                let len = api_state.sample_data.len() as i64;
                let new_pos = match method {
                    1 => cur + dist,
                    2 => len + dist,
                    _ => dist,
                }
                .max(0) as u64;
                api_state.file_positions.insert(h, new_pos);
                new_pos & 0xFFFF_FFFF
            }
        }
        "setfilepointerex" => {
            let h = args.get(0).copied().unwrap_or(0);
            if api_state.is_self_handle(h) {
                let dist = args.get(1).copied().unwrap_or(0) as i64;
                let method = args.get(3).copied().unwrap_or(0);
                let cur = *api_state.file_positions.get(&h).unwrap_or(&0) as i64;
                let len = api_state.sample_data.len() as i64;
                let new_pos = match method {
                    1 => cur + dist,
                    2 => len + dist,
                    _ => dist,
                }
                .max(0) as u64;
                api_state.file_positions.insert(h, new_pos);
                if let Some(p) = args.get(2).copied().filter(|&p| p >= 0x10000) {
                    let _ = uc.mem_write(p, &new_pos.to_le_bytes());
                }
            }
            1
        }

        // --- Time & Anti-Evasion ---
        "gettickcount" | "timegettime" => {
            api_state.simulated_tick_count = api_state.simulated_tick_count.wrapping_add(1000);
            api_state.simulated_tick_count & 0xFFFFFFFF
        }
        "gettickcount64" => {
            api_state.simulated_tick_count = api_state.simulated_tick_count.wrapping_add(1000);
            api_state.simulated_tick_count
        }
        "sleep" | "sleepex" => {
            let ms = args.get(0).copied().unwrap_or(1000).max(1000);
            api_state.simulated_tick_count = api_state.simulated_tick_count.wrapping_add(ms);
            0
        }
        // Kaspersky-style time skipping: every clock query moves the emulated
        // clock forward, so a sample that waits for time to pass (a sleep loop, a
        // timed bomb) finishes at once instead of burning the whole budget.
        "queryperformancecounter" => {
            let ptr = args.first().copied().unwrap_or(0);
            api_state.simulated_tick_count = api_state.simulated_tick_count.wrapping_add(1000);
            let v = api_state.simulated_tick_count.wrapping_mul(10_000);
            if ptr >= 0x10000 {
                let _ = uc.mem_write(ptr, &v.to_le_bytes());
            }
            1
        }
        "queryperformancefrequency" => {
            let ptr = args.first().copied().unwrap_or(0);
            if ptr >= 0x10000 {
                let _ = uc.mem_write(ptr, &10_000_000u64.to_le_bytes());
            }
            1
        }

        // --- Dynamic API Resolution ---
        "getprocaddress" => {
            let proc_arg = args.get(1).copied().unwrap_or(0);
            let func_name = if proc_arg <= 0xFFFF {
                format!("ordinal_{}", proc_arg)
            } else {
                read_ansi_string(uc, proc_arg, 128)
                    .unwrap_or_else(|| format!("unknown_proc_{:#x}", proc_arg))
                    .to_ascii_lowercase()
            };

            let allocated_hook = api_state.next_hook_addr;
            api_state.next_hook_addr = api_state.next_hook_addr.wrapping_add(8);

            // The DLL of the module handle: its calling convention (msvcrt is cdecl)
            // and the rebuilt import table depend on it.
            let module = args.first().copied().unwrap_or(0);
            let dll = api_state
                .dll_bases
                .iter()
                .find(|&(_, &base)| base == module && module != 0)
                .map_or_else(|| "dynamic".to_string(), |(name, _)| name.clone());
            dllname_to_functionlist
                .entry(dll)
                .or_default()
                .push((func_name, allocated_hook));

            allocated_hook
        }

        // --- Registry ---
        "regopenkeya" | "regopenkeyw" | "regopenkeyexa" | "regopenkeyexw" | "regcreatekeya"
        | "regcreatekeyw" | "regcreatekeyexa" | "regcreatekeyexw" | "regqueryvaluea"
        | "regqueryvaluew" | "regqueryvalueexa" | "regqueryvalueexw" | "regsetvaluea"
        | "regsetvaluew" | "regsetvalueexa" | "regsetvalueexw" | "regdeletekeya"
        | "regdeletekeyw" | "regdeletevaluea" | "regdeletevaluew" | "regclosekey" => 0, // ERROR_SUCCESS

        // --- Process & Command Execution ---
        "createprocessa" | "createprocessw" => 1,
        "shellexecutea" | "shellexecutew" => 42, // > 32 indicates success
        "shellexecuteexa" | "shellexecuteexw" => 1,
        "winexec" => 32,
        "openprocess" => 0x1020,
        "terminateprocess" => {
            if args.first().copied().unwrap_or(0) == 0 {
                0
            } else {
                1
            }
        }
        "exitprocess" => 0,
        "getcurrentprocess" => 0xFFFFFFFFFFFFFFFFu64,

        // --- Network ---
        "winhttpopen" => 0x3000,
        "winhttpconnect" => 0x3004,
        "winhttpopenrequest" => 0x3008,
        "winhttpsendrequest"
        | "winhttpreceiveresponse"
        | "winhttpreaddata"
        | "winhttpclosehandle" => 1,
        "internetopena" | "internetopenw" => 0x3000,
        "internetconnecta" | "internetconnectw" => 0x3004,
        "httpopenrequesta" | "httpopenrequestw" => 0x3008,
        "httpsendrequesta" | "httpsendrequestw" | "internetclosehandle" => 1,
        "urldownloadtofilea" | "urldownloadtofilew" => 0,
        "wsastartup" => 0,
        "socket" => 0x5000,
        "connect" | "wsaconnect" | "closesocket" => 0,
        "send" => 1,
        "recv" => 0,
        "freeaddrinfo" => 0,
        "getaddrinfo" | "getaddrinfow" => {
            let node_ptr = args.get(0).copied().unwrap_or(0);
            let service_ptr = args.get(1).copied().unwrap_or(0);
            let pp_result = args.get(3).copied().unwrap_or(0);

            let node_name = if norm.ends_with('w') {
                read_wide_string(uc, node_ptr, 512)
            } else {
                read_ansi_string(uc, node_ptr, 512)
            };

            let port = if service_ptr >= 0x10000 {
                let serv_str = if norm.ends_with('w') {
                    read_wide_string(uc, service_ptr, 32)
                } else {
                    read_ansi_string(uc, service_ptr, 32)
                };
                match serv_str.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
                    Some(ref s) if s == "https" => 443,
                    Some(ref s) if s == "http" => 80,
                    Some(ref s) if s == "ftp" => 21,
                    Some(ref s) if s == "ssh" => 22,
                    Some(ref s) if s == "dns" || s == "domain" => 53,
                    Some(ref s) => s.parse::<u16>().unwrap_or(80),
                    None => 80,
                }
            } else {
                80
            };

            let fake_ip = if let Some(ref name) = node_name {
                api_state.resolve_or_assign_fake_ip(name)
            } else {
                [192, 0, 2, 1]
            };

            if pp_result >= 0x10000 {
                let is_64 = api_state.is_64;
                // Allocate sockaddr_in (16 bytes)
                let sockaddr_addr = alloc_net_stub(uc, api_state, 16);
                let ai_size = if is_64 { 48 } else { 32 };
                let ai_addr = alloc_net_stub(uc, api_state, ai_size);
                if sockaddr_addr >= 0x10000 && ai_addr >= 0x10000 {
                    let mut sa_buf = [0u8; 16];
                    sa_buf[0..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
                    sa_buf[2..4].copy_from_slice(&port.to_be_bytes()); // sin_port (big-endian)
                    sa_buf[4..8].copy_from_slice(&fake_ip); // sin_addr
                    let _ = uc.mem_write(sockaddr_addr, &sa_buf);

                    let mut ai_buf = vec![0u8; ai_size];
                    ai_buf[4..8].copy_from_slice(&2u32.to_le_bytes()); // ai_family = AF_INET (2)
                    ai_buf[8..12].copy_from_slice(&1u32.to_le_bytes()); // ai_socktype = SOCK_STREAM (1)
                    ai_buf[12..16].copy_from_slice(&6u32.to_le_bytes()); // ai_protocol = IPPROTO_TCP (6)
                    if is_64 {
                        ai_buf[0x10..0x18].copy_from_slice(&16u64.to_le_bytes()); // ai_addrlen = 16
                        ai_buf[0x20..0x28].copy_from_slice(&sockaddr_addr.to_le_bytes()); // ai_addr
                        let _ = uc.mem_write(ai_addr, &ai_buf);
                        let _ = uc.mem_write(pp_result, &ai_addr.to_le_bytes());
                    } else {
                        ai_buf[0x10..0x14].copy_from_slice(&16u32.to_le_bytes()); // ai_addrlen = 16
                        ai_buf[0x18..0x1C].copy_from_slice(&(sockaddr_addr as u32).to_le_bytes()); // ai_addr
                        let _ = uc.mem_write(ai_addr, &ai_buf);
                        let _ = uc.mem_write(pp_result, &(ai_addr as u32).to_le_bytes());
                    }
                }
            }
            0 // STATUS_SUCCESS
        }
        "gethostbyname" => {
            let name_ptr = args.get(0).copied().unwrap_or(0);
            let name = read_ansi_string(uc, name_ptr, 512);
            let fake_ip = if let Some(ref n) = name {
                api_state.resolve_or_assign_fake_ip(n)
            } else {
                [192, 0, 2, 1]
            };

            let is_64 = api_state.is_64;
            // 1. IP buffer (4 bytes)
            let ip_addr = alloc_net_stub(uc, api_state, 16);
            let ptr_size = if is_64 { 8 } else { 4 };
            let addr_list_addr = alloc_net_stub(uc, api_state, ptr_size * 2);
            let host_str_addr = alloc_net_stub(uc, api_state, 16);
            let hostent_size = if is_64 { 32 } else { 16 };
            let hostent_addr = alloc_net_stub(uc, api_state, hostent_size);

            if ip_addr < 0x10000
                || addr_list_addr < 0x10000
                || host_str_addr < 0x10000
                || hostent_addr < 0x10000
            {
                return 0;
            }

            let _ = uc.mem_write(ip_addr, &fake_ip);
            if is_64 {
                let mut list_buf = [0u8; 16];
                list_buf[0..8].copy_from_slice(&ip_addr.to_le_bytes());
                let _ = uc.mem_write(addr_list_addr, &list_buf);
            } else {
                let mut list_buf = [0u8; 8];
                list_buf[0..4].copy_from_slice(&(ip_addr as u32).to_le_bytes());
                let _ = uc.mem_write(addr_list_addr, &list_buf);
            }

            let _ = uc.mem_write(host_str_addr, b"fakehost\0");

            let mut he_buf = vec![0u8; hostent_size];
            if is_64 {
                he_buf[0..8].copy_from_slice(&host_str_addr.to_le_bytes());
                he_buf[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
                he_buf[0x12..0x14].copy_from_slice(&4u16.to_le_bytes());
                he_buf[0x18..0x20].copy_from_slice(&addr_list_addr.to_le_bytes());
            } else {
                he_buf[0..4].copy_from_slice(&(host_str_addr as u32).to_le_bytes());
                he_buf[0x08..0x0A].copy_from_slice(&2u16.to_le_bytes());
                he_buf[0x0A..0x0C].copy_from_slice(&4u16.to_le_bytes());
                he_buf[0x0C..0x10].copy_from_slice(&(addr_list_addr as u32).to_le_bytes());
            }
            let _ = uc.mem_write(hostent_addr, &he_buf);
            hostent_addr
        }

        // --- Crypto ---
        "cryptacquirecontexta" | "cryptacquirecontextw" => 1,
        "cryptgenrandom" | "cryptcreatehash" | "crypthashdata" | "cryptderivekey" => 1,
        "cryptencrypt"
        | "cryptdecrypt"
        | "cryptdestroyhash"
        | "cryptdestroykey"
        | "cryptreleasecontext" => 1,
        "bcryptopenalgorithmprovider"
        | "bcryptclosealgorithmprovider"
        | "bcryptgenrandom"
        | "bcryptencrypt"
        | "bcryptdecrypt" => 0, // STATUS_SUCCESS

        // --- Module & Memory ---
        "loadlibrarya" | "loadlibraryw" | "loadlibraryexa" | "loadlibraryexw" => {
            let lib_name_arg = args.get(0).copied().unwrap_or(0);
            let name = if norm.ends_with('w') {
                read_wide_string(uc, lib_name_arg, 512)
            } else {
                read_ansi_string(uc, lib_name_arg, 512)
            };
            if let Some(ref n) = name {
                if let Some(base) = find_dll_base(&api_state.dll_bases, n) {
                    return base;
                }
            }
            fake_module(uc, api_state, name.as_deref().unwrap_or("unknown.dll"))
        }
        "freelibrary" => 1,
        "getmodulehandlea" | "getmodulehandlew" => {
            let mod_name_arg = args.get(0).copied().unwrap_or(0);
            if mod_name_arg == 0 {
                api_state.image_base
            } else {
                let name = if norm.ends_with('w') {
                    read_wide_string(uc, mod_name_arg, 512)
                } else {
                    read_ansi_string(uc, mod_name_arg, 512)
                };
                if let Some(ref n) = name {
                    if let Some(base) = find_dll_base(&api_state.dll_bases, n) {
                        base
                    } else {
                        // In Win32, GetModuleHandle returns NULL (0) if the module is not found
                        0
                    }
                } else {
                    api_state.image_base
                }
            }
        }
        "getmodulehandleexa" | "getmodulehandleexw" => 1,
        "getmodulefilenamea" | "getmodulefilenamew" => {
            // Report the emulated module's own path and actually write it, so a
            // loader that reopens itself (overlay/stager pattern) finds it.
            let buf = args.get(1).copied().unwrap_or(0);
            let cap = args.get(2).copied().unwrap_or(0) as usize;
            if buf < 0x10000 || cap == 0 {
                return api_state.self_path.chars().count() as u64;
            }
            if norm.ends_with('w') {
                let units: Vec<u16> = api_state.self_path.encode_utf16().collect();
                let n = units.len().min(cap - 1);
                let mut bytes = Vec::with_capacity((n + 1) * 2);
                for u in &units[..n] {
                    bytes.extend_from_slice(&u.to_le_bytes());
                }
                bytes.extend_from_slice(&0u16.to_le_bytes());
                let _ = uc.mem_write(buf, &bytes);
                n as u64
            } else {
                let bytes = api_state.self_path.as_bytes();
                let n = bytes.len().min(cap - 1);
                let mut out = bytes[..n].to_vec();
                out.push(0);
                let _ = uc.mem_write(buf, &out);
                n as u64
            }
        }
        "virtualalloc" => {
            let req_addr = args.get(0).copied().unwrap_or(0);
            let raw_size = args.get(1).copied().unwrap_or(0x1000);
            // Cap allocation size to 64MB and avoid overflow across FFI boundary
            let size = raw_size.min(64 * 1024 * 1024).max(0x1000);
            let page_aligned = size.saturating_add(0xFFF) & !0xFFF;

            if req_addr >= 0x10000 {
                let target = req_addr & !0xFFF;
                if !map_pages_at(uc, target, page_aligned) {
                    return 0;
                }
                target
            } else {
                let addr = api_state.next_alloc_addr;
                // Guard against upper bound collision with HOOK_ADDR (0x7F000000) or DLL regions
                if addr.saturating_add(page_aligned) >= ALLOC_END {
                    return 0; // Out of memory
                }
                if uc.mem_map(addr, page_aligned).is_err() {
                    return 0;
                }
                api_state.next_alloc_addr =
                    addr.saturating_add(page_aligned).saturating_add(0x10000);
                addr
            }
        }
        "virtualallocex" => {
            let req_addr = args.get(1).copied().unwrap_or(0);
            let raw_size = args.get(2).copied().unwrap_or(0x1000);
            let size = raw_size.min(64 * 1024 * 1024).max(0x1000);
            let page_aligned = size.saturating_add(0xFFF) & !0xFFF;

            if req_addr >= 0x10000 {
                let target = req_addr & !0xFFF;
                if !map_pages_at(uc, target, page_aligned) {
                    return 0;
                }
                target
            } else {
                let addr = api_state.next_alloc_addr;
                if addr.saturating_add(page_aligned) >= ALLOC_END {
                    return 0;
                }
                if uc.mem_map(addr, page_aligned).is_err() {
                    return 0;
                }
                api_state.next_alloc_addr =
                    addr.saturating_add(page_aligned).saturating_add(0x10000);
                addr
            }
        }
        "virtualfree" => 1,
        "virtualprotect" => {
            let old_protect_ptr = args.get(3).copied().unwrap_or(0);
            if old_protect_ptr >= 0x10000 {
                let _ = uc.mem_write(old_protect_ptr, &0x40u32.to_le_bytes()); // PAGE_EXECUTE_READWRITE
            }
            1
        }
        "interlockedincrement"
        | "interlockeddecrement"
        | "interlockedexchange"
        | "interlockedexchangeadd"
        | "interlockedcompareexchange" => {
            let target = args.first().copied().unwrap_or(0);
            let arg = |i: usize| args.get(i).copied().unwrap_or(0) as u32;
            let mut cur = [0u8; 4];
            if target < 0x10000 || uc.mem_read(target, &mut cur).is_err() {
                return 0;
            }
            let old = u32::from_le_bytes(cur);
            let (new, ret) = match &*norm {
                "interlockedincrement" => (old.wrapping_add(1), old.wrapping_add(1)),
                "interlockeddecrement" => (old.wrapping_sub(1), old.wrapping_sub(1)),
                "interlockedexchange" => (arg(1), old),
                "interlockedexchangeadd" => (old.wrapping_add(arg(1)), old),
                _ => (if old == arg(2) { arg(1) } else { old }, old),
            };
            let _ = uc.mem_write(target, &new.to_le_bytes());
            ret as u64
        }
        "except_handler3" | "except_handler4_common" => 1,
        "isdebuggerpresent" => 0,
        "checkremotedebuggerpresent" => {
            let pb_debugger_present = args.get(1).copied().unwrap_or(0);
            if pb_debugger_present >= 0x10000 {
                let _ = uc.mem_write(pb_debugger_present, &0u32.to_le_bytes()); // FALSE
            }
            1
        }
        "getlasterror" | "setlasterror" => 0,

        // --- System information ---
        "getstartupinfoa" | "getstartupinfow" => {
            // STARTUPINFO: cb, then all zero (no window flags, no std handles).
            let out = args.first().copied().unwrap_or(0);
            let cb: u32 = if api_state.is_64 { 104 } else { 68 };
            if out >= 0x10000 {
                let mut si = vec![0u8; cb as usize];
                si[..4].copy_from_slice(&cb.to_le_bytes());
                let _ = uc.mem_write(out, &si);
            }
            0
        }
        "getstdhandle" => match args.first().copied().unwrap_or(0) as u32 {
            n @ 0xFFFF_FFF4..=0xFFFF_FFF6 => 0x10 + (0xFFFF_FFF6 - n) as u64 * 4,
            _ => u64::MAX, // INVALID_HANDLE_VALUE
        },
        "getsysteminfo" | "getnativesysteminfo" => {
            let out = args.first().copied().unwrap_or(0);
            if out >= 0x10000 {
                let _ = uc.mem_write(out, &system_info(api_state.is_64));
            }
            0
        }
        "iswow64process" => {
            let out = args.get(1).copied().unwrap_or(0);
            if out >= 0x10000 {
                let _ = uc.mem_write(out, &0u32.to_le_bytes());
            }
            1
        }
        "getvolumeinformationa" | "getvolumeinformationw" => {
            let serial = args.get(4).copied().unwrap_or(0);
            if serial >= 0x10000 {
                let _ = uc.mem_write(serial, &0x5A3C_91E2u32.to_le_bytes());
            }
            1
        }
        "getlogicaldrivestringsa" | "getlogicaldrivestringsw" => {
            let (cap, buf) = (
                args.first().copied().unwrap_or(0),
                args.get(1).copied().unwrap_or(0),
            );
            let wide = norm.ends_with('w');
            let text: Vec<u8> = if wide {
                wide_z("C:\\").into_iter().chain([0, 0]).collect()
            } else {
                b"C:\\\0\0".to_vec()
            };
            let chars = text.len() as u64 / if wide { 2 } else { 1 };
            if buf < 0x10000 || cap < chars {
                return chars;
            }
            if uc.mem_write(buf, &text).is_err() {
                return 0;
            }
            chars - 1
        }
        // --- Strings ---
        "widechartomultibyte" => {
            let (src, cch, dst, cap) = (
                args.get(2).copied().unwrap_or(0),
                args.get(3).copied().unwrap_or(0) as u32 as i32,
                args.get(4).copied().unwrap_or(0),
                args.get(5).copied().unwrap_or(0) as usize,
            );
            let Some(units) = read_units(uc, src, cch, 2) else {
                return 0;
            };
            let bytes: Vec<u8> = char::decode_utf16(units.iter().map(|&u| u as u16))
                .map(|c| {
                    c.ok()
                        .filter(|c| (*c as u32) < 0x100)
                        .map_or(b'?', |c| c as u8)
                })
                .collect();
            write_units(uc, dst, cap, &bytes, 1)
        }
        "multibytetowidechar" => {
            let (src, cch, dst, cap) = (
                args.get(2).copied().unwrap_or(0),
                args.get(3).copied().unwrap_or(0) as u32 as i32,
                args.get(4).copied().unwrap_or(0),
                args.get(5).copied().unwrap_or(0) as usize,
            );
            let Some(units) = read_units(uc, src, cch, 1) else {
                return 0;
            };
            let wide: Vec<u8> = units
                .iter()
                .flat_map(|&u| (u as u16).to_le_bytes())
                .collect();
            write_units(uc, dst, cap, &wide, 2)
        }
        "charnexta" | "charnextw" => {
            let p = args.first().copied().unwrap_or(0);
            let unit = if norm.ends_with('w') { 2 } else { 1 };
            match uc.mem_read_vec(p, unit as usize) {
                Ok(c) if c.iter().any(|&b| b != 0) => p + unit,
                _ => p,
            }
        }
        "charpreva" | "charprevw" => {
            let (start, p) = (
                args.first().copied().unwrap_or(0),
                args.get(1).copied().unwrap_or(0),
            );
            let unit = if norm.ends_with('w') { 2 } else { 1 };
            if p > start { p - unit } else { start }
        }
        "lstrlena" | "lstrlenw" => {
            let unit = if norm.ends_with('w') { 2 } else { 1 };
            read_units(uc, args.first().copied().unwrap_or(0), -1, unit)
                .map_or(0, |u| u.len().saturating_sub(1) as u64)
        }
        "lstrcmpa" | "lstrcmpw" | "lstrcmpia" | "lstrcmpiw" => {
            let unit = if norm.ends_with('w') { 2 } else { 1 };
            let fold = norm.starts_with("lstrcmpi");
            let (Some(a), Some(b)) = (
                read_units(uc, args.first().copied().unwrap_or(0), -1, unit),
                read_units(uc, args.get(1).copied().unwrap_or(0), -1, unit),
            ) else {
                return 0;
            };
            let key = |s: &[u32]| -> Vec<u32> {
                s.iter()
                    .map(|&c| {
                        if fold && c < 0x80 {
                            (c as u8).to_ascii_lowercase() as u32
                        } else {
                            c
                        }
                    })
                    .collect()
            };
            match key(&a).cmp(&key(&b)) {
                std::cmp::Ordering::Less => (-1i64) as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        // --- C runtime memory / string functions ---
        "memcpy" | "memmove" => {
            let (dst, src, n) = (arg(args, 0), arg(args, 1), arg(args, 2).min(CRT_MAX));
            if let Ok(b) = uc.mem_read_vec(src, n as usize) {
                let _ = uc.mem_write(dst, &b);
            }
            dst
        }
        "memset" => {
            let (dst, n) = (arg(args, 0), arg(args, 2).min(CRT_MAX));
            let _ = uc.mem_write(dst, &vec![arg(args, 1) as u8; n as usize]);
            dst
        }
        "memcmp" => {
            let n = arg(args, 2).min(CRT_MAX) as usize;
            match (
                uc.mem_read_vec(arg(args, 0), n),
                uc.mem_read_vec(arg(args, 1), n),
            ) {
                (Ok(a), Ok(b)) => ordering(a.cmp(&b)),
                _ => 0,
            }
        }
        "strlen" | "wcslen" => {
            let unit = if norm.starts_with('w') { 2 } else { 1 };
            read_units(uc, arg(args, 0), -1, unit).map_or(0, |u| u.len().saturating_sub(1) as u64)
        }
        "strcmp" | "wcscmp" | "stricmp" | "strcmpi" | "wcsicmp" | "strncmp" | "wcsncmp"
        | "strnicmp" | "wcsnicmp" => {
            let unit = if norm.starts_with('w') { 2 } else { 1 };
            let fold = norm.contains("icmp") || norm == "strcmpi";
            // strncmp: at most n characters; the strings end at their NUL either way.
            let max = if norm.contains("ncmp") || norm.contains("nicmp") {
                arg(args, 2).min(1 << 16) as usize
            } else {
                1 << 16
            };
            let read = |a: u64| {
                read_units(uc, a, -1, unit).map(|mut v| {
                    v.truncate(max);
                    v
                })
            };
            let (Some(a), Some(b)) = (read(arg(args, 0)), read(arg(args, 1))) else {
                return 0;
            };
            let key = |s: &[u32]| -> Vec<u32> {
                s.iter()
                    .map(|&c| {
                        if fold && c < 0x80 {
                            (c as u8).to_ascii_lowercase() as u32
                        } else {
                            c
                        }
                    })
                    .collect()
            };
            ordering(key(&a).cmp(&key(&b)))
        }
        "strcpy" | "wcscpy" => {
            let unit = if norm.starts_with('w') { 2 } else { 1 };
            copy_z(uc, arg(args, 0), arg(args, 1), 1 << 16, unit)
        }
        "strncpy" | "wcsncpy" => {
            // Copies up to n characters and pads the rest of n with NULs.
            let unit = if norm.starts_with('w') { 2 } else { 1 };
            let (dst, n) = (arg(args, 0), arg(args, 2).min(1 << 16));
            let mut src = read_units(uc, arg(args, 1), -1, unit).unwrap_or_default();
            src.resize(n as usize, 0);
            let bytes: Vec<u8> = src
                .iter()
                .flat_map(|&c| {
                    if unit == 2 {
                        (c as u16).to_le_bytes().to_vec()
                    } else {
                        vec![c as u8]
                    }
                })
                .collect();
            let _ = uc.mem_write(dst, &bytes);
            dst
        }
        "p__environ" | "p__wenviron" => {
            let is_64 = api_state.is_64;
            let envp = scratch(uc, api_state, "envp", &ptr_bytes(0, is_64));
            scratch(uc, api_state, "penvp", &ptr_bytes(envp, is_64))
        }

        // --- Global / Local memory (fixed blocks: the handle is the pointer) ---
        "globalalloc" | "localalloc" => {
            let size = args.get(1).copied().unwrap_or(0);
            heap_alloc(uc, api_state, size)
        }
        "globalrealloc" | "localrealloc" => {
            let (old, size) = (
                args.first().copied().unwrap_or(0),
                args.get(1).copied().unwrap_or(0),
            );
            let new = heap_alloc(uc, api_state, size);
            let keep = api_state
                .heap_sizes
                .get(&old)
                .copied()
                .unwrap_or(0)
                .min(size);
            if new != 0 && old >= 0x10000 && keep > 0 {
                if let Ok(data) = uc.mem_read_vec(old, keep as usize) {
                    let _ = uc.mem_write(new, &data);
                }
            }
            new
        }
        "globallock" | "locallock" | "globalhandle" | "localhandle" => {
            args.first().copied().unwrap_or(0)
        }
        "globalsize" | "localsize" => api_state
            .heap_sizes
            .get(&args.first().copied().unwrap_or(0))
            .copied()
            .unwrap_or(0),
        "getcpinfo" => {
            // CPINFO: MaxCharSize 1, DefaultChar "?", no lead bytes.
            let out = args.get(1).copied().unwrap_or(0);
            if out >= 0x10000 {
                let mut info = [0u8; 18];
                info[..4].copy_from_slice(&1u32.to_le_bytes());
                info[4] = b'?';
                let _ = uc.mem_write(out, &info);
            }
            1
        }
        "getusernamea" | "getusernamew" => {
            let (buf, size_ptr) = (
                args.first().copied().unwrap_or(0),
                args.get(1).copied().unwrap_or(0),
            );
            let wide = norm.ends_with('w');
            let name = if wide { wide_z("user") } else { ansi_z("user") };
            let chars = 5u32;
            let cap = if size_ptr >= 0x10000 {
                uc.mem_read_vec(size_ptr, 4)
                    .ok()
                    .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            } else {
                0
            };
            if size_ptr >= 0x10000 {
                let _ = uc.mem_write(size_ptr, &chars.to_le_bytes());
            }
            if buf < 0x10000 || cap < chars || uc.mem_write(buf, &name).is_err() {
                return 0;
            }
            1
        }

        // --- Heap ---
        "heapalloc" | "rtlallocateheap" => {
            let size = args.get(2).copied().unwrap_or(0);
            heap_alloc(uc, api_state, size)
        }
        "heaprealloc" => {
            let (old, size) = (
                args.get(2).copied().unwrap_or(0),
                args.get(3).copied().unwrap_or(0),
            );
            let new = heap_alloc(uc, api_state, size);
            let keep = api_state
                .heap_sizes
                .get(&old)
                .copied()
                .unwrap_or(0)
                .min(size);
            if new != 0 && old >= 0x10000 && keep > 0 {
                if let Ok(data) = uc.mem_read_vec(old, keep as usize) {
                    let _ = uc.mem_write(new, &data);
                }
            }
            new
        }
        // C runtime heap (msvcrt / ucrt), on the same heap as HeapAlloc.
        "malloc" | "operator_new" | "aligned_malloc" => heap_alloc(uc, api_state, arg(args, 0)),
        "calloc" => {
            let n = arg(args, 0).saturating_mul(arg(args, 1)).min(CRT_MAX);
            let a = heap_alloc(uc, api_state, n);
            if a != 0 {
                let _ = uc.mem_write(a, &vec![0u8; n as usize]);
            }
            a
        }
        "realloc" => {
            let (old, size) = (arg(args, 0), arg(args, 1));
            let new = heap_alloc(uc, api_state, size);
            let keep = api_state
                .heap_sizes
                .get(&old)
                .copied()
                .unwrap_or(0)
                .min(size);
            if new != 0 && old >= 0x10000 && keep > 0 {
                if let Ok(data) = uc.mem_read_vec(old, keep as usize) {
                    let _ = uc.mem_write(new, &data);
                }
            }
            new
        }
        "free" | "aligned_free" => 0,
        // DuplicateHandle(src_process, src, dst_process, *dst, access, inherit, options):
        // the copy is the same handle (pseudo handles of the current thread / process
        // become a fixed real-looking one).
        "duplicatehandle" => {
            let (src, dst) = (arg(args, 1), arg(args, 3));
            let h = if src >= 0xFFFF_FFFF_FFFF_FFF0 {
                0x1200 + (src & 0xF) * 4
            } else {
                src
            };
            if dst >= 0x10000 {
                let bytes = h.to_le_bytes();
                let _ = uc.mem_write(dst, &bytes[..if api_state.is_64 { 8 } else { 4 }]);
            }
            1
        }
        // --- Process environment ---
        "getcommandlinea" => scratch(
            uc,
            api_state,
            "cmdline_a",
            &ansi_z(&format!("\"{PROGRAM_PATH}\"")),
        ),
        "getcommandlinew" => scratch(
            uc,
            api_state,
            "cmdline_w",
            &wide_z(&format!("\"{PROGRAM_PATH}\"")),
        ),
        "getenvironmentstrings" | "getenvironmentstringsa" => {
            scratch(uc, api_state, "env_a", b"PATH=C:\\Windows\\system32\0\0")
        }
        "getenvironmentstringsw" => {
            let mut w = wide_z("PATH=C:\\Windows\\system32");
            w.extend_from_slice(&[0, 0]);
            scratch(uc, api_state, "env_w", &w)
        }
        "getwindowsdirectorya"
        | "getwindowsdirectoryw"
        | "getsystemdirectorya"
        | "getsystemdirectoryw" => {
            let dir = if norm.starts_with("getwindows") {
                WINDOWS_DIR
            } else {
                SYSTEM_DIR
            };
            let (buf, cap) = (
                args.get(0).copied().unwrap_or(0),
                args.get(1).copied().unwrap_or(0),
            );
            write_dir(uc, buf, cap, dir, norm.ends_with('w'))
        }
        "encodepointer" | "decodepointer" => args.get(0).copied().unwrap_or(0),
        "lstrcpyna" | "lstrcpynw" => {
            let unit = if norm.ends_with('w') { 2 } else { 1 };
            copy_z(
                uc,
                args.get(0).copied().unwrap_or(0),
                args.get(1).copied().unwrap_or(0),
                args.get(2).copied().unwrap_or(0),
                unit,
            )
        }
        "lstrcpya" | "lstrcpyw" => {
            let unit = if norm.ends_with('w') { 2 } else { 1 };
            copy_z(
                uc,
                args.get(0).copied().unwrap_or(0),
                args.get(1).copied().unwrap_or(0),
                4096,
                unit,
            )
        }
        // --- CRT startup (msvcrt / ucrt) ---
        "p__fmode" => scratch(uc, api_state, "fmode", &[0u8; 4]),
        "p__commode" => scratch(uc, api_state, "commode", &[0u8; 4]),
        // UCRT: int *__p___argc(), char ***__p___argv(), wchar_t ***__p___wargv().
        "p___argc" => scratch(uc, api_state, "argc", &1u32.to_le_bytes()),
        "p___argv" | "p___wargv" => {
            let is_64 = api_state.is_64;
            let wide = norm == "p___wargv";
            let path = if wide {
                scratch(uc, api_state, "argv0_w", &wide_z(PROGRAM_PATH))
            } else {
                scratch(uc, api_state, "argv0_a", &ansi_z(PROGRAM_PATH))
            };
            let mut argv = ptr_bytes(path, is_64);
            argv.extend(ptr_bytes(0, is_64));
            let argv = scratch(uc, api_state, if wide { "argv_w" } else { "argv_a" }, &argv);
            scratch(
                uc,
                api_state,
                if wide { "pargv_w" } else { "pargv_a" },
                &ptr_bytes(argv, is_64),
            )
        }
        // FILE *__acrt_iob_func(unsigned): stdin, stdout, stderr (opaque, zeroed).
        "acrt_iob_func" => {
            let iob = scratch(uc, api_state, "iob", &[0u8; 3 * 0x58]);
            if iob == 0 {
                0
            } else {
                iob + arg(args, 0).min(2) * 0x58
            }
        }
        "get_initial_narrow_environment" => {
            let is_64 = api_state.is_64;
            scratch(uc, api_state, "envp", &ptr_bytes(0, is_64))
        }
        // __getmainargs(int *argc, char ***argv, char ***envp, int wildcard, _startupinfo *)
        "getmainargs" | "wgetmainargs" => {
            let is_64 = api_state.is_64;
            let wide = norm.starts_with('w');
            let path = if wide {
                scratch(uc, api_state, "argv0_w", &wide_z(PROGRAM_PATH))
            } else {
                scratch(uc, api_state, "argv0_a", &ansi_z(PROGRAM_PATH))
            };
            let mut argv = ptr_bytes(path, is_64);
            argv.extend(ptr_bytes(0, is_64));
            let argv = scratch(uc, api_state, if wide { "argv_w" } else { "argv_a" }, &argv);
            let envp = scratch(uc, api_state, "envp", &ptr_bytes(0, is_64));
            let out = |i: usize| args.get(i).copied().unwrap_or(0);
            if out(0) >= 0x10000 {
                let _ = uc.mem_write(out(0), &1u32.to_le_bytes());
            }
            if out(1) >= 0x10000 {
                let _ = uc.mem_write(out(1), &ptr_bytes(argv, is_64));
            }
            if out(2) >= 0x10000 {
                let _ = uc.mem_write(out(2), &ptr_bytes(envp, is_64));
            }
            0
        }

        // --- Fallback ---
        _ => {
            if let Some(spec) = get_api_spec(api_name) {
                spec.default_ret
            } else {
                guess_default_return(api_name)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emu::{Arch, Mode, Prot, GuestCpu};

    #[test]
    fn test_normalize_api_name() {
        assert_eq!(
            normalize_api_name("KERNEL32.DLL!CreateFileW"),
            "createfilew"
        );
        assert_eq!(normalize_api_name("kernel32.createfilea"), "createfilea");
        assert_eq!(normalize_api_name("__imp_Sleep@4"), "sleep");
        assert_eq!(normalize_api_name("_exit"), "exit");
    }

    #[test]
    fn test_api_stub_table_lookup() {
        let spec_cfw = get_api_spec("CreateFileW").expect("CreateFileW in table");
        assert_eq!(spec_cfw.arg_count, 7);
        assert_eq!(spec_cfw.default_ret, 0x1000);
        assert_eq!(spec_cfw.string_args, &[(0, StringType::Wide)]);

        let spec_rf = get_api_spec("ReadFile").expect("ReadFile in table");
        assert_eq!(spec_rf.arg_count, 5);
        assert_eq!(spec_rf.default_ret, 1);
        assert!(spec_rf.string_args.is_empty());

        // Process
        assert_eq!(get_api_spec("CreateProcessW").unwrap().arg_count, 10);
        assert_eq!(get_api_spec("WinExec").unwrap().arg_count, 2);

        // Crypto
        assert_eq!(get_api_spec("CryptEncrypt").unwrap().arg_count, 7);
        assert_eq!(get_api_spec("BCryptEncrypt").unwrap().arg_count, 10);
    }

    #[test]
    fn test_handle_api_call_state_and_dynamic_resolution() {
        let mut uc = GuestCpu::new(Arch::X86, Mode::MODE_32).expect("GuestCpu new");
        let mem_addr = 0x10000u64;
        uc.mem_map(mem_addr, 0x2000, Prot::ALL).expect("mem_map");

        let mut state = ApiState::default();
        let mut dll_map = HashMap::new();

        // 1. CreateFileW
        let h1 = handle_api_call(
            &mut uc,
            "CreateFileW",
            &[0, 0, 0, 0, 0, 0, 0],
            &mut state,
            &mut dll_map,
        );
        assert_eq!(h1, 0x1000);

        // 2. ReadFile
        let buf_addr = mem_addr;
        let bytes_read_ptr = mem_addr + 0x100;
        let to_read = 64u64;
        let ret_rf = handle_api_call(
            &mut uc,
            "ReadFile",
            &[h1, buf_addr, to_read, bytes_read_ptr, 0],
            &mut state,
            &mut dll_map,
        );
        assert_eq!(ret_rf, 1);
        let mut read_bytes_out = [0u8; 4];
        uc.mem_read(bytes_read_ptr, &mut read_bytes_out)
            .expect("mem_read");
        assert_eq!(u32::from_le_bytes(read_bytes_out), 64);

        // 3. FindFirstFileW / FindNextFileW
        let find_data_ptr = mem_addr + 0x200;
        let find_h = handle_api_call(
            &mut uc,
            "FindFirstFileW",
            &[0, find_data_ptr],
            &mut state,
            &mut dll_map,
        );
        assert_eq!(find_h, 0x1004);

        let next1 = handle_api_call(
            &mut uc,
            "FindNextFileW",
            &[find_h, find_data_ptr],
            &mut state,
            &mut dll_map,
        );
        assert_eq!(next1, 1);
        let next2 = handle_api_call(
            &mut uc,
            "FindNextFileW",
            &[find_h, find_data_ptr],
            &mut state,
            &mut dll_map,
        );
        assert_eq!(next2, 0);

        // 4. Dynamic GetProcAddress
        let proc_name_addr = mem_addr + 0x300;
        uc.mem_write(proc_name_addr, b"VirtualProtect\0")
            .expect("mem_write proc name");
        let dyn_hook = handle_api_call(
            &mut uc,
            "GetProcAddress",
            &[0x400000, proc_name_addr],
            &mut state,
            &mut dll_map,
        );
        assert_eq!(dyn_hook, 0x7F080000);

        // Verify registered in dll_map
        let resolved = resolve_api_name(&HashMap::new(), dyn_hook, &dll_map);
        assert_eq!(resolved.as_deref(), Some("virtualprotect"));

        // 5. Time progression
        let t1 = handle_api_call(&mut uc, "GetTickCount", &[], &mut state, &mut dll_map);
        let t2 = handle_api_call(&mut uc, "GetTickCount", &[], &mut state, &mut dll_map);
        assert_eq!(t2, t1 + 1000);

        // 6. Unknown API defaults to guess_default_return
        assert_eq!(
            handle_api_call(&mut uc, "NonExistentApi123", &[], &mut state, &mut dll_map),
            0
        );
        assert_eq!(
            handle_api_call(&mut uc, "RegCustomSecretKey", &[], &mut state, &mut dll_map),
            0
        );
    }

    #[test]
    fn test_string_reading_and_probing() {
        let mut uc = GuestCpu::new(Arch::X86, Mode::MODE_32).expect("GuestCpu new");
        let mem_addr = 0x20000u64;
        uc.mem_map(mem_addr, 0x1000, Prot::ALL).expect("mem_map");

        // ANSI string
        let ansi_str = b"C:\\test\\sample.exe\0";
        uc.mem_write(mem_addr, ansi_str).expect("mem_write ansi");
        let read_ansi = read_ansi_string(&uc, mem_addr, 512);
        assert_eq!(read_ansi.as_deref(), Some("C:\\test\\sample.exe"));

        // Wide string
        let wide_str: Vec<u8> = "C:\\test\\file.txt\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        uc.mem_write(mem_addr + 0x100, &wide_str)
            .expect("mem_write wide");
        let read_wide = read_wide_string(&uc, mem_addr + 0x100, 512);
        assert_eq!(read_wide.as_deref(), Some("C:\\test\\file.txt"));

        // Probe string
        let probed_ansi = probe_string_arg(&uc, mem_addr, false);
        assert_eq!(probed_ansi.as_deref(), Some("C:\\test\\sample.exe"));

        let probed_wide = probe_string_arg(&uc, mem_addr + 0x100, true);
        assert_eq!(probed_wide.as_deref(), Some("C:\\test\\file.txt"));

        // Invalid / non-string probe
        assert!(probe_string_arg(&uc, 0, false).is_none());
        assert!(probe_string_arg(&uc, 0x50, false).is_none());
    }

    #[test]
    fn test_estimate_x86_stdcall_arg_count() {
        let mut uc = GuestCpu::new(Arch::X86, Mode::MODE_32).expect("GuestCpu new");
        let code_addr = 0x30000u64;
        uc.mem_map(code_addr, 0x1000, Prot::ALL).expect("mem_map");

        // Simulate x86 code:
        // push ebx (1 byte, 0x53)
        // push 0 (2 bytes, 0x6A 0x00)
        // push eax (1 byte, 0x50)
        // call dword ptr [0x401000] (6 bytes, 0xFF 0x15 0x00 0x10 0x40 0x00)
        // ret_addr here: code_addr + offset + code.len()
        let code = [0x53, 0x6A, 0x00, 0x50, 0xFF, 0x15, 0x00, 0x10, 0x40, 0x00];
        let offset = 0x100u64;
        uc.mem_write(code_addr + offset, &code)
            .expect("mem_write code");
        let ret_addr = code_addr + offset + code.len() as u64;

        let estimated = estimate_x86_stdcall_arg_count(&uc, ret_addr);
        assert_eq!(estimated, Some(3));
    }

    #[test]
    fn crt_memory_and_string_functions() {
        let mut uc = GuestCpu::new(Arch::X86, Mode::MODE_64).expect("GuestCpu new");
        let mut st = ApiState::default();
        let mut dll_map = HashMap::new();
        let mut call = |uc: &mut GuestCpu<'_, ()>, st: &mut ApiState, name: &str, args: &[u64]| {
            handle_api_call(uc, name, args, st, &mut dll_map)
        };
        let buf = call(&mut uc, &mut st, "HeapAlloc", &[0x150000, 0, 0x400]);
        let (a, b, out) = (buf, buf + 0x100, buf + 0x200);
        uc.mem_write(a, b".cfg xyz").unwrap();
        uc.mem_write(b, b".CFGa ").unwrap();

        assert_eq!(call(&mut uc, &mut st, "memcpy", &[out, a, 8]), out);
        assert_eq!(uc.mem_read_as_vec(out, 8).unwrap(), b".cfg xyz");
        assert_eq!(call(&mut uc, &mut st, "memset", &[out, 0x41, 3]), out);
        assert_eq!(uc.mem_read_as_vec(out, 4).unwrap(), b"AAAg");
        assert_eq!(call(&mut uc, &mut st, "memcmp", &[a, a, 8]), 0);
        assert_eq!(call(&mut uc, &mut st, "strlen", &[a]), 4);
        // `_stricmp` and `_strnicmp` (the leading `_` is dropped).
        assert_eq!(
            call(&mut uc, &mut st, "_strnicmp", &[a, b, 4]),
            0,
            "first 4, case folded"
        );
        assert_ne!(
            call(&mut uc, &mut st, "_stricmp", &[a, b]),
            0,
            "whole strings differ"
        );
        assert_ne!(
            call(&mut uc, &mut st, "strncmp", &[a, b, 4]),
            0,
            "case matters"
        );
        assert_eq!(call(&mut uc, &mut st, "strncpy", &[out, a, 6]), out);
        assert_eq!(
            uc.mem_read_as_vec(out, 6).unwrap(),
            b".cfg  ",
            "padded with NULs"
        );
    }

    #[test]
    fn test_string_and_system_info_handlers() {
        let mut uc = GuestCpu::new(Arch::X86, Mode::MODE_32).expect("GuestCpu new");
        let mut st = ApiState::default();
        let mut dll_map = HashMap::new();
        let mut call = |uc: &mut GuestCpu<'_, ()>, st: &mut ApiState, name: &str, args: &[u64]| {
            handle_api_call(uc, name, args, st, &mut dll_map)
        };
        let buf = call(&mut uc, &mut st, "HeapAlloc", &[0x150000, 0, 0x400]);
        let (a, w, out) = (buf, buf + 0x100, buf + 0x200);
        uc.mem_write(a, b"Hello\0").unwrap();
        uc.mem_write(w, &wide_z("hello")).unwrap();

        // WideCharToMultiByte: size query, then the conversion (with the NUL).
        assert_eq!(
            call(
                &mut uc,
                &mut st,
                "WideCharToMultiByte",
                &[0, 0, w, u32::MAX as u64, 0, 0, 0, 0]
            ),
            6
        );
        assert_eq!(
            call(
                &mut uc,
                &mut st,
                "WideCharToMultiByte",
                &[0, 0, w, u32::MAX as u64, out, 6, 0, 0]
            ),
            6
        );
        assert_eq!(read_ansi_string(&uc, out, 16).unwrap(), "hello");
        assert_eq!(
            call(
                &mut uc,
                &mut st,
                "WideCharToMultiByte",
                &[0, 0, w, u32::MAX as u64, out, 3, 0, 0]
            ),
            0,
            "too small a buffer"
        );
        assert_eq!(
            call(
                &mut uc,
                &mut st,
                "MultiByteToWideChar",
                &[0, 0, a, 5, out, 16]
            ),
            5
        );
        assert_eq!(
            read_wide_string(&uc, out, 5)
                .unwrap()
                .chars()
                .take(5)
                .collect::<String>(),
            "Hello"
        );

        // lstrcmp / lstrcmpi / lstrlen / CharNext.
        assert_eq!(call(&mut uc, &mut st, "lstrcmpiA", &[a, a]), 0);
        uc.mem_write(out, b"HELLO\0").unwrap();
        assert_eq!(call(&mut uc, &mut st, "lstrcmpiA", &[a, out]), 0);
        assert_ne!(call(&mut uc, &mut st, "lstrcmpA", &[a, out]), 0);
        uc.mem_write(out, b"World\0").unwrap();
        assert_eq!(
            call(&mut uc, &mut st, "lstrcmpiA", &[a, out]) as u32,
            u32::MAX,
            "less than"
        );
        assert_eq!(call(&mut uc, &mut st, "lstrlenA", &[a]), 5);
        assert_eq!(call(&mut uc, &mut st, "lstrlenW", &[w]), 5);
        assert_eq!(call(&mut uc, &mut st, "CharNextA", &[a]), a + 1);
        assert_eq!(
            call(&mut uc, &mut st, "CharNextA", &[a + 5]),
            a + 5,
            "stays on the NUL"
        );
        assert_eq!(call(&mut uc, &mut st, "CharNextW", &[w]), w + 2);

        // GetSystemInfo: page size and allocation granularity where x86 has them.
        call(&mut uc, &mut st, "GetSystemInfo", &[out]);
        let si = uc.mem_read_as_vec(out, 36).unwrap();
        assert_eq!(u32::from_le_bytes(si[4..8].try_into().unwrap()), 0x1000);
        assert_eq!(u32::from_le_bytes(si[28..32].try_into().unwrap()), 0x1_0000);
        assert_eq!(system_info(true).len(), 48);
        assert_eq!(system_info(false).len(), 36);

        // GetStartupInfo: cb set, the rest zero; GetStdHandle: one handle per stream.
        uc.mem_write(out, &[0xAA; 68]).unwrap();
        call(&mut uc, &mut st, "GetStartupInfoA", &[out]);
        let si = uc.mem_read_as_vec(out, 68).unwrap();
        assert_eq!(u32::from_le_bytes(si[..4].try_into().unwrap()), 68);
        assert!(si[4..].iter().all(|&b| b == 0));
        // GlobalAlloc / Lock / Size / ReAlloc: real blocks, contents kept.
        let g = call(&mut uc, &mut st, "GlobalAlloc", &[0x40, 16]);
        assert!(g >= 0x10000);
        assert_eq!(call(&mut uc, &mut st, "GlobalLock", &[g]), g);
        assert_eq!(call(&mut uc, &mut st, "GlobalSize", &[g]), 16);
        uc.mem_write(g, b"keep").unwrap();
        let g2 = call(&mut uc, &mut st, "GlobalReAlloc", &[g, 64, 0]);
        assert_eq!(uc.mem_read_as_vec(g2, 4).unwrap(), b"keep");
        // GetUserNameA: the size first, then the name.
        uc.mem_write(out + 0x100, &0u32.to_le_bytes()).unwrap();
        assert_eq!(
            call(&mut uc, &mut st, "GetUserNameA", &[out, out + 0x100]),
            0
        );
        assert_eq!(
            uc.mem_read_as_vec(out + 0x100, 4).unwrap(),
            5u32.to_le_bytes()
        );
        assert_eq!(
            call(&mut uc, &mut st, "GetUserNameA", &[out, out + 0x100]),
            1
        );
        assert_eq!(read_ansi_string(&uc, out, 16).unwrap(), "user");
        let std: Vec<u64> = [-10i64, -11, -12]
            .iter()
            .map(|&n| call(&mut uc, &mut st, "GetStdHandle", &[n as u64]))
            .collect();
        assert_eq!(std, [0x10, 0x14, 0x18]);
        assert_eq!(
            call(&mut uc, &mut st, "GetStdHandle", &[5]) as u32,
            u32::MAX
        );

        // An ordinal means something only with its DLL (GetProcAddress by ordinal
        // names it `ordinal_N`, the import table `OrdinalN`).
        assert_eq!(
            get_ordinal_spec("Ordinal17", Some("comctl32.dll")).map(|s| s.arg_count),
            Some(0)
        );
        assert_eq!(
            get_ordinal_spec("ordinal_680", Some("shell32.dll")).map(|s| s.name),
            Some("isuseranadmin")
        );
        assert!(get_ordinal_spec("Ordinal17", Some("ws2_32.dll")).is_none());
    }

    #[test]
    fn huge_heap_request_is_recorded_as_mapped() {
        // A program asks for 16 GB, then reallocates: the copy must stay within what was mapped.
        let mut uc = GuestCpu::new(Arch::X86, Mode::MODE_32).expect("GuestCpu new");
        let mut st = ApiState::default();
        let mut dll_map = HashMap::new();
        let mut call = |uc: &mut GuestCpu<'_, ()>, st: &mut ApiState, name: &str, args: &[u64]| {
            handle_api_call(uc, name, args, st, &mut dll_map)
        };
        let huge = 16u64 << 30;
        let a = call(&mut uc, &mut st, "HeapAlloc", &[0x150000, 0, huge]);
        assert!(a >= 0x10000);
        assert_eq!(st.heap_sizes[&a], ALLOC_MAX);
        uc.mem_write(a, b"keep").unwrap();
        let b = call(&mut uc, &mut st, "HeapReAlloc", &[0x150000, 0, a, huge + 1]);
        assert_eq!(uc.mem_read_as_vec(b, 4).unwrap(), b"keep");
        let c = call(&mut uc, &mut st, "realloc", &[b, huge]);
        let _ = call(&mut uc, &mut st, "GlobalReAlloc", &[c, huge, 0]);
    }

    #[test]
    fn test_crt_startup_heap_and_environment() {
        let mut uc = GuestCpu::new(Arch::X86, Mode::MODE_32).expect("GuestCpu new");
        let mut st = ApiState::default();
        let mut dll_map = HashMap::new();
        let mut call = |uc: &mut GuestCpu<'_, ()>, st: &mut ApiState, name: &str, args: &[u64]| {
            handle_api_call(uc, name, args, st, &mut dll_map)
        };

        // Heap blocks are distinct, zeroed, and HeapReAlloc keeps the old contents.
        let a = call(&mut uc, &mut st, "HeapAlloc", &[0x150000, 0, 8]);
        let b = call(&mut uc, &mut st, "HeapAlloc", &[0x150000, 0, 8]);
        assert!(a >= 0x10000 && b >= a + 8);
        uc.mem_write(a, b"abcdefgh").unwrap();
        let c = call(&mut uc, &mut st, "HeapReAlloc", &[0x150000, 0, a, 32]);
        assert_eq!(uc.mem_read_as_vec(c, 8).unwrap(), b"abcdefgh");

        // The command line is written once and keeps its address.
        let cmd = call(&mut uc, &mut st, "GetCommandLineA", &[]);
        assert_eq!(
            read_ansi_string(&uc, cmd, 512).unwrap(),
            format!("\"{PROGRAM_PATH}\"")
        );
        assert_eq!(call(&mut uc, &mut st, "GetCommandLineA", &[]), cmd);

        // GetWindowsDirectory: length when it fits, size needed otherwise.
        let buf = call(&mut uc, &mut st, "HeapAlloc", &[0x150000, 0, 64]);
        assert_eq!(
            call(&mut uc, &mut st, "GetWindowsDirectoryA", &[buf, 64]),
            WINDOWS_DIR.len() as u64
        );
        assert_eq!(read_ansi_string(&uc, buf, 64).unwrap(), WINDOWS_DIR);
        assert_eq!(
            call(&mut uc, &mut st, "GetWindowsDirectoryA", &[buf, 4]),
            WINDOWS_DIR.len() as u64 + 1
        );

        // __getmainargs: argc = 1, argv[0] = the program, argv[1] = NULL.
        let outs = call(&mut uc, &mut st, "HeapAlloc", &[0x150000, 0, 12]);
        assert_eq!(
            call(
                &mut uc,
                &mut st,
                "__getmainargs",
                &[outs, outs + 4, outs + 8, 0, 0]
            ),
            0
        );
        let rd = |uc: &GuestCpu<'_, ()>, a: u64| {
            u32::from_le_bytes(uc.mem_read_as_vec(a, 4).unwrap().try_into().unwrap()) as u64
        };
        assert_eq!(rd(&uc, outs), 1);
        let argv = rd(&uc, outs + 4);
        assert_eq!(
            read_ansi_string(&uc, rd(&uc, argv), 512).unwrap(),
            PROGRAM_PATH
        );
        assert_eq!(rd(&uc, argv + 4), 0);

        // InterlockedIncrement returns the new value and stores it.
        uc.mem_write(buf, &41u32.to_le_bytes()).unwrap();
        assert_eq!(call(&mut uc, &mut st, "InterlockedIncrement", &[buf]), 42);
        assert_eq!(rd(&uc, buf), 42);
    }

    #[test]
    fn test_virtualalloc_mapping_and_out_pointers() {
        let mut uc = GuestCpu::new(Arch::X86, Mode::MODE_32).expect("GuestCpu new");
        let mut state = ApiState::default();
        let mut dll_map = HashMap::new();

        // VirtualAlloc with NULL req_addr
        let alloc_addr = handle_api_call(
            &mut uc,
            "VirtualAlloc",
            &[0, 0x1000, 0x1000, 0x40],
            &mut state,
            &mut dll_map,
        );
        assert!(alloc_addr >= 0x10000);
        // Verify mapped by writing and reading
        let test_payload = b"MZ\x90\x00PACKED_SHELLCODE";
        assert!(uc.mem_write(alloc_addr, test_payload).is_ok());
        let mut read_back = vec![0u8; test_payload.len()];
        assert!(uc.mem_read(alloc_addr, &mut read_back).is_ok());
        assert_eq!(read_back, test_payload);

        // VirtualProtect old_protect out pointer
        let old_protect_ptr = alloc_addr + 0x100;
        let ret_vp = handle_api_call(
            &mut uc,
            "VirtualProtect",
            &[alloc_addr, 0x1000, 0x20, old_protect_ptr],
            &mut state,
            &mut dll_map,
        );
        assert_eq!(ret_vp, 1);
        let mut old_prot_buf = [0u8; 4];
        assert!(uc.mem_read(old_protect_ptr, &mut old_prot_buf).is_ok());
        assert_eq!(u32::from_le_bytes(old_prot_buf), 0x40);

        // CheckRemoteDebuggerPresent out pointer
        let dbg_ptr = alloc_addr + 0x200;
        // Pre-fill with 1 (TRUE) to ensure it gets cleared to 0 (FALSE)
        uc.mem_write(dbg_ptr, &1u32.to_le_bytes()).unwrap();
        let ret_dbg = handle_api_call(
            &mut uc,
            "CheckRemoteDebuggerPresent",
            &[0xFFFFFFFF, dbg_ptr],
            &mut state,
            &mut dll_map,
        );
        assert_eq!(ret_dbg, 1);
        let mut dbg_buf = [0u8; 4];
        assert!(uc.mem_read(dbg_ptr, &mut dbg_buf).is_ok());
        assert_eq!(u32::from_le_bytes(dbg_buf), 0);
    }

    #[test]
    fn test_cdecl_detection_and_find_data_structures() {
        let mut uc = GuestCpu::new(Arch::X86, Mode::MODE_32).expect("GuestCpu new");
        let mem = 0x40000u64;
        uc.mem_map(mem, 0x1000, Prot::ALL).expect("mem_map");

        // Cdecl check
        assert!(is_cdecl_api("wsprintfA", None));
        assert!(is_cdecl_api("wsprintfW", None));
        assert!(is_cdecl_api("sprintf", None));
        assert!(is_cdecl_api("_snprintf", None));
        assert!(is_cdecl_api("strlen", Some("msvcrt.dll")));
        assert!(is_cdecl_api("malloc", Some("ucrtbase.dll")));
        assert!(is_cdecl_api(
            "memcpy",
            Some("api-ms-win-crt-string-l1-1-0.dll")
        ));
        assert!(!is_cdecl_api("CreateFileW", Some("kernel32.dll")));
        assert!(!is_cdecl_api("VirtualAlloc", Some("kernel32.dll")));

        // FindDataA (320 bytes)
        assert!(write_fake_find_data_a(&mut uc, mem, "payload.exe"));
        let mut buf_a = [0u8; 320];
        assert!(uc.mem_read(mem, &mut buf_a).is_ok());
        assert_eq!(
            u32::from_le_bytes([buf_a[0], buf_a[1], buf_a[2], buf_a[3]]),
            0x80
        );
        let filename_a = String::from_utf8_lossy(&buf_a[44..44 + 11]);
        assert_eq!(filename_a, "payload.exe");

        // FindDataW (592 bytes)
        let mem_w = mem + 0x400;
        assert!(write_fake_find_data_w(&mut uc, mem_w, "payload.exe"));
        let mut buf_w = [0u8; 592];
        assert!(uc.mem_read(mem_w, &mut buf_w).is_ok());
        assert_eq!(
            u32::from_le_bytes([buf_w[0], buf_w[1], buf_w[2], buf_w[3]]),
            0x80
        );
    }

    #[test]
    fn test_module_handles_and_alloc_safety() {
        let mut uc = GuestCpu::new(Arch::X86, Mode::MODE_32).expect("GuestCpu new");
        let mut state = ApiState::default();
        let mut dll_map = HashMap::new();
        state
            .dll_bases
            .insert("kernel32.dll".to_string(), 0x7B000000);
        state.dll_bases.insert("ntdll.dll".to_string(), 0x7C000000);

        // find_dll_base matching
        assert_eq!(
            find_dll_base(&state.dll_bases, "kernel32.dll"),
            Some(0x7B000000)
        );
        assert_eq!(
            find_dll_base(&state.dll_bases, "KERNEL32"),
            Some(0x7B000000)
        );
        assert_eq!(
            find_dll_base(&state.dll_bases, "C:\\Windows\\System32\\ntdll.dll"),
            Some(0x7C000000)
        );
        assert_eq!(find_dll_base(&state.dll_bases, "unknown.dll"), None);

        // GetModuleHandle(NULL) returns image_base
        let h_null = handle_api_call(&mut uc, "GetModuleHandleA", &[0], &mut state, &mut dll_map);
        assert_eq!(h_null, state.image_base);

        // VirtualAlloc with huge/overflowing size is capped and doesn't panic
        let huge_alloc = handle_api_call(
            &mut uc,
            "VirtualAlloc",
            &[0, u64::MAX, 0x1000, 0x40],
            &mut state,
            &mut dll_map,
        );
        assert!(huge_alloc >= 0x10000);

        // LoadLibrary of a DLL that is not loaded maps a dummy PE header of its own.
        let h_dyn = handle_api_call(&mut uc, "LoadLibraryA", &[0], &mut state, &mut dll_map);
        assert_eq!(h_dyn, FAKE_MODULE_BASE);
        let mut mz_buf = [0u8; 2];
        assert!(uc.mem_read(FAKE_MODULE_BASE, &mut mz_buf).is_ok());
        assert_eq!(&mz_buf, b"MZ");

        // Each DLL its own base, the same one every time, found by GetModuleHandle;
        // GetProcAddress files a function under the DLL of the handle it was given.
        let name = handle_api_call(
            &mut uc,
            "HeapAlloc",
            &[0x150000, 0, 64],
            &mut state,
            &mut dll_map,
        );
        uc.mem_write(name, b"C:\\Windows\\System32\\MSVCRT\0")
            .unwrap();
        let msvcrt = handle_api_call(&mut uc, "LoadLibraryA", &[name], &mut state, &mut dll_map);
        assert!(msvcrt > h_dyn);
        assert_eq!(
            handle_api_call(&mut uc, "LoadLibraryA", &[name], &mut state, &mut dll_map),
            msvcrt
        );
        assert_eq!(
            handle_api_call(
                &mut uc,
                "GetModuleHandleA",
                &[name],
                &mut state,
                &mut dll_map
            ),
            msvcrt
        );
        uc.mem_write(name, b"strlen\0").unwrap();
        let proc = handle_api_call(
            &mut uc,
            "GetProcAddress",
            &[msvcrt, name],
            &mut state,
            &mut dll_map,
        );
        assert_eq!(
            resolve_api_and_dll(proc, &dll_map),
            (Some("strlen".into()), Some("msvcrt.dll".into()))
        );
        assert!(is_cdecl_api("strlen", Some("msvcrt.dll")));
    }

    #[test]
    fn test_network_stubs_dns_and_sockaddr() {
        let mut uc = GuestCpu::new(Arch::X86, Mode::MODE_32).expect("GuestCpu new");
        let mut state = ApiState::default();
        let mut dll_map = HashMap::new();

        // 1. DNS Cache and RFC 5737 TEST-NET assignment
        let ip1 = state.resolve_or_assign_fake_ip("c2.evil.com");
        assert_eq!(ip1, [192, 0, 2, 1]);
        let ip2 = state.resolve_or_assign_fake_ip("download.evil.com");
        assert_eq!(ip2, [192, 0, 2, 2]);
        // Same domain returns same IP
        assert_eq!(
            state.resolve_or_assign_fake_ip("C2.EVIL.COM"),
            [192, 0, 2, 1]
        );

        // Multi-subnet rollover resistance across TEST-NET blocks:
        // Advance to TEST-NET-2 (index 254)
        state.next_fake_ip_index = 254;
        let ip_net2 = state.resolve_or_assign_fake_ip("net2.evil.com");
        assert_eq!(ip_net2, [198, 51, 100, 1]);
        // Advance to TEST-NET-3 (index 508)
        state.next_fake_ip_index = 508;
        let ip_net3 = state.resolve_or_assign_fake_ip("net3.evil.com");
        assert_eq!(ip_net3, [203, 0, 113, 1]);
        // Advance to extended private range (index 762)
        state.next_fake_ip_index = 762;
        let ip_priv = state.resolve_or_assign_fake_ip("priv.evil.com");
        assert_eq!(ip_priv, [10, 200, 0, 1]);
        // Verify original ip1 mapping was NOT overwritten
        assert_eq!(
            state.ip_to_host.get(&ip1).map(|s| s.as_str()),
            Some("c2.evil.com")
        );

        // 2. sockaddr_in parsing and endpoint formatting
        let sa_addr = 0x35000u64;
        uc.mem_map(sa_addr, 0x1000, Prot::ALL).expect("mem_map");
        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
        sa[2..4].copy_from_slice(&443u16.to_be_bytes()); // port 443
        sa[4..8].copy_from_slice(&ip1); // 192.0.2.1
        uc.mem_write(sa_addr, &sa).expect("mem_write");

        let parsed = parse_sockaddr(&uc, sa_addr, 16);
        assert_eq!(parsed, Some(([192, 0, 2, 1], 443)));
        let ep = format_endpoint(&state, [192, 0, 2, 1], 443);
        assert_eq!(ep, "c2.evil.com:443");

        // Unknown IP formats numerically
        let ep_raw = format_endpoint(&state, [10, 0, 0, 1], 80);
        assert_eq!(ep_raw, "10.0.0.1:80");

        // 3. getaddrinfo with "https" service string resolves to port 443
        let pp_result = 0x36000u64;
        uc.mem_map(pp_result, 0x1000, Prot::ALL).expect("mem_map");
        let node_name_addr = 0x37000u64;
        uc.mem_map(node_name_addr, 0x1000, Prot::ALL)
            .expect("mem_map");
        uc.mem_write(node_name_addr, b"api.victim.com\0")
            .expect("mem_write");
        let svc_name_addr = 0x38000u64;
        uc.mem_map(svc_name_addr, 0x1000, Prot::ALL)
            .expect("mem_map");
        uc.mem_write(svc_name_addr, b"https\0").expect("mem_write");

        let res_ai = handle_api_call(
            &mut uc,
            "getaddrinfo",
            &[node_name_addr, svc_name_addr, 0, pp_result],
            &mut state,
            &mut dll_map,
        );
        assert_eq!(res_ai, 0); // STATUS_SUCCESS

        let mut res_ai_ptr_buf = [0u8; 4];
        assert!(uc.mem_read(pp_result, &mut res_ai_ptr_buf).is_ok());
        let ai_addr = u32::from_le_bytes(res_ai_ptr_buf) as u64;
        // Verify allocated in 0x78000000 region
        assert!(ai_addr >= 0x78000000 && ai_addr < 0x7F000000);

        // Read ai_addr field inside addrinfo (offset 0x18 in 32-bit)
        let mut sa_ptr_buf = [0u8; 4];
        assert!(uc.mem_read(ai_addr + 0x18, &mut sa_ptr_buf).is_ok());
        let sa_ptr = u32::from_le_bytes(sa_ptr_buf) as u64;
        assert!(sa_ptr >= 0x78000000 && sa_ptr < 0x7F000000);

        // Verify sockaddr_in family = 2 and port is 443 (big-endian)
        let mut resolved_sa = [0u8; 8];
        assert!(uc.mem_read(sa_ptr, &mut resolved_sa).is_ok());
        assert_eq!(u16::from_le_bytes([resolved_sa[0], resolved_sa[1]]), 2);
        assert_eq!(u16::from_be_bytes([resolved_sa[2], resolved_sa[3]]), 443);

        // 4. gethostbyname returns non-null hostent pointer in 0x78000000 region
        let he_addr = handle_api_call(
            &mut uc,
            "gethostbyname",
            &[node_name_addr],
            &mut state,
            &mut dll_map,
        );
        assert!(he_addr >= 0x78000000 && he_addr < 0x7F000000);
        // Read h_addr_list pointer at offset 0x0C in 32-bit
        let mut addr_list_ptr_buf = [0u8; 4];
        assert!(uc.mem_read(he_addr + 0x0C, &mut addr_list_ptr_buf).is_ok());
        let addr_list_ptr = u32::from_le_bytes(addr_list_ptr_buf) as u64;
        // Read in_addr pointer at addr_list[0]
        let mut in_addr_ptr_buf = [0u8; 4];
        assert!(uc.mem_read(addr_list_ptr, &mut in_addr_ptr_buf).is_ok());
        let in_addr_ptr = u32::from_le_bytes(in_addr_ptr_buf) as u64;
        let mut ip_bytes = [0u8; 4];
        assert!(uc.mem_read(in_addr_ptr, &mut ip_bytes).is_ok());
        assert_eq!(ip_bytes, state.resolve_or_assign_fake_ip("api.victim.com"));

        // 5. TerminateProcess(0) returns 0 (failure)
        let term_res = handle_api_call(
            &mut uc,
            "TerminateProcess",
            &[0, 1],
            &mut state,
            &mut dll_map,
        );
        assert_eq!(term_res, 0);
    }
}

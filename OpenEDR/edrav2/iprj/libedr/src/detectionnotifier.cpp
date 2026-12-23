//
// edrav2.libedr project
//
// Author: Emirhan Ucan (20.08.2026)
//
///
/// @file DetectionNotifier class implementation
///
/// @addtogroup edr
/// @{
#include "pch.h"
#include "detectionnotifier.h"
#include "eventenricher.h"
#include "openedr_static_runtime.h"
#include "ransomware_engine.h"

#include <libcore/inc/kstack_resolve.hpp>
#include <libcore/inc/zerotrust.hpp>
#include <libcore/inc/service.hpp>
#include <libcloud/inc/fls.hpp>

#include <deque>
#include <filesystem>
#include <vector>
#include <atomic>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <algorithm>
#include <cctype>
#include <memory>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <chrono>
#include <cwctype>
#include <tlhelp32.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")

// Set component for logging
#undef CMD_COMPONENT
#define CMD_COMPONENT "detnotif"

namespace cmd {

// Locate (and load) owlyshield_ransom.dll from the install layout. The RPC
// handlers used GetModuleHandleW only, which returned NULL whenever the
// firewall bridge had not loaded it yet (DLL in edrgui\ or a different
// folder) — every MITM/Cloud toggle then silently failed.
static HMODULE getOwlyshieldModule()
{
	HMODULE h = ::GetModuleHandleW(L"owlyshield_ransom.dll");
	if (h != nullptr)
		return h;

	std::vector<std::wstring> candidates;
	wchar_t exePath[MAX_PATH] = {};
	const DWORD n = ::GetModuleFileNameW(nullptr, exePath, MAX_PATH);
	if (n > 0 && n < MAX_PATH)
	{
		const std::filesystem::path exeDir = std::filesystem::path(exePath).parent_path();
		std::error_code ec;
		for (const auto& c : {
			exeDir / L"owlyshield_ransom.dll",
			exeDir / L"edrgui" / L"owlyshield_ransom.dll",
			exeDir / L"bin" / L"owlyshield_ransom.dll",
			exeDir.parent_path() / L"owlyshield_ransom.dll",
			exeDir.parent_path() / L"edrgui" / L"owlyshield_ransom.dll",
			exeDir.parent_path() / L"bin" / L"owlyshield_ransom.dll",
			std::filesystem::path(LR"(C:\Program Files\HydraDragonAntivirus\OpenEDR\edrgui\owlyshield_ransom.dll)"),
			std::filesystem::path(LR"(C:\Program Files\HydraDragonAntivirus\OpenEDR\bin\owlyshield_ransom.dll)"),
			std::filesystem::path(LR"(C:\Program Files\HydraDragonAntivirus\OpenEDR\owlyshield_ransom.dll)"),
		})
		{
			if (std::filesystem::is_regular_file(c, ec) && !ec)
				candidates.emplace_back(c.wstring());
		}
	}
	for (const auto& p : candidates)
	{
		HMODULE m = ::LoadLibraryW(p.c_str());
		if (m != nullptr)
			return m;
	}
	return ::LoadLibraryW(L"owlyshield_ransom.dll");
}

// Core Windows processes an antivirus must never terminate/quarantine from a
// behavioral verdict: the explorer.exe MLE_PSW_STEALER false positive kept
// closing File Explorer because the reaction blindly trusted the event.
static bool isProtectedSystemProcessPath(const std::string& sPath)
{
	if (sPath.empty())
		return false;
	std::string s = sPath;
	std::replace(s.begin(), s.end(), '/', '\\');
	for (char& ch : s)
		ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
	if (s.find("\\windows\\") == std::string::npos)
		return false;
	const size_t pos = s.rfind('\\');
	const std::string base = (pos == std::string::npos) ? s : s.substr(pos + 1);
	static const char* const kAlways[] = {
		"explorer.exe", "winlogon.exe", "userinit.exe", "lsass.exe", "services.exe",
		"smss.exe", "csrss.exe", "wininit.exe", "svchost.exe", "dwm.exe",
		"logonui.exe", "consent.exe"
	};
	for (const char* name : kAlways)
	{
		if (base == name)
			return true;
	}
	const bool inSystemDir =
		s.find("\\windows\\system32\\") != std::string::npos ||
		s.find("\\windows\\syswow64\\") != std::string::npos ||
		s.find("\\windows\\winsxs\\") != std::string::npos;
	static const char* const kSys[] = {
		"taskhostw.exe", "sihost.exe", "searchhost.exe", "shellexperiencehost.exe",
		"startmenuexperiencehost.exe", "runtimebroker.exe", "ctfmon.exe", "spoolsv.exe",
		"audiodg.exe", "fontdrvhost.exe", "securityhealthservice.exe", "msmpeng.exe",
		"msiexec.exe", "wuauclt.exe"
	};
	if (inSystemDir)
	{
		for (const char* name : kSys)
		{
			if (base == name)
				return true;
		}
	}
	return false;
}

void warmUpStaticEngine()
{
	// Only the first call starts a thread; EnsureInitialized() is itself one-shot
	// behind a function-local static, so a later call just returns the module.
	static std::atomic<bool> s_started{ false };
	if (s_started.exchange(true))
		return;

	std::thread([]()
	{
		const ULONGLONG t0 = ::GetTickCount64();
		DWORD nError = ERROR_SUCCESS;
		HMODULE hModule = openedr_static::EnsureInitialized("startup-warmup", &nError);
		const ULONGLONG nElapsed = ::GetTickCount64() - t0;

		if (hModule)
		{
			LOGLVL(Detailed, "detnotif: openedr_static engine ready after " << nElapsed
				<< " ms (startup warm-up)");
		}
		else
		{
			// EnsureInitialized() throttles retries to one per 5s, so the first
			// verdict request after a failure gets nullptr and the trust check
			// fails closed until the next attempt. Say so in the log rather than
			// leaving it to be inferred from a burst of untrusted modules.
			LOGLVL(Critical, "detnotif: openedr_static warm-up FAILED after " << nElapsed
				<< " ms, error=0x" << std::hex << nError << std::dec
				<< "; the first verdict request will retry");
		}
	}).detach();
}

namespace {

	static std::atomic<bool> s_fProtectionPaused = false;
	static std::mutex s_mtxQuarantineLock;
	static std::unordered_map<uint64_t, std::string> s_quarantinedPids; // pid/gid -> original quarantined malware path
	static std::unordered_set<std::string> s_quarantinedPaths;          // lowercase paths already quarantined
	static std::unordered_set<std::string> s_quarantinedHashes;         // lowercase hashes (SHA-256) of detected malware
	static std::mutex s_mtxMalwareDb;
	static std::atomic<bool> s_bMalwareDbLoaded = false;

	static const wchar_t* const c_szMalwareDbDirs[] = {
		L"C:\\ProgramData\\HydraDragonBackups",
		L"C:\\ProgramData\\edrsvc"
	};
	static const wchar_t* const c_szMalwareDbFile = L"detected_malware.db";

	static std::string toLowerStr(std::string s)
	{
		std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
		return s;
	}

	// True when a hosts line maps a host other than the stock Windows localhost
	// entry. Same judgment as openedr_static's hosts.rs (`check_hosts_file`):
	// inline comments are ignored, and "127.x / 0.0.0.0 / ::1 -> localhost
	// [localhost.localdomain]" is the default mapping, never a modification.
	static bool isHijackingHostsLine(const std::string& line)
	{
		std::string body = line;
		const size_t hash = body.find('#');
		if (hash != std::string::npos)
			body.resize(hash);

		std::istringstream iss(body);
		std::string ip;
		if (!(iss >> ip))
			return false; // blank or comment-only
		// Only IPv4 ('.') / IPv6 (':') mappings are entries; anything else is left as-is.
		if (ip.find('.') == std::string::npos && ip.find(':') == std::string::npos)
			return false;
		const std::string ipLow = toLowerStr(ip);
		const bool isLoopback = ipLow == "0.0.0.0" || ipLow == "::1" || ipLow.rfind("127.", 0) == 0;

		std::string host;
		while (iss >> host)
		{
			const std::string hostLow = toLowerStr(host);
			if (!(isLoopback && (hostLow == "localhost" || hostLow == "localhost.localdomain")))
				return true;
		}
		return false; // only the default localhost mapping (or an IP with no host)
	}

	// Sanitizes %SystemRoot%\System32\drivers\etc\hosts: removes every line that maps a
	// host other than the stock localhost entry (see isHijackingHostsLine); comments,
	// blank lines and the default localhost mapping are kept.
	// Returns true if hijacking entries were found and removed.
	static bool sanitizeHostsFile()
	{
		wchar_t wsHostsPath[MAX_PATH * 2] = {};
		if (::ExpandEnvironmentStringsW(L"%SystemRoot%\\System32\\drivers\\etc\\hosts", wsHostsPath,
				static_cast<DWORD>(std::size(wsHostsPath))) == 0)
			return false;

		std::ifstream ifs(wsHostsPath);
		if (!ifs.is_open()) return false;

		std::vector<std::string> cleanLines;
		std::string line;
		bool bModified = false;

		while (std::getline(ifs, line))
		{
			if (isHijackingHostsLine(line))
				bModified = true;
			else
				cleanLines.push_back(line);
		}
		ifs.close();

		if (bModified)
		{
			std::ofstream ofs(wsHostsPath, std::ios::trunc);
			if (ofs.is_open()) {
				for (const auto& l : cleanLines) {
					ofs << l << "\n";
				}
			}
			LOGLVL(Critical, "detnotif: Removed hijacking entries from the hosts file");
		}
		return bModified;
	}

} // namespace

// Expands 8.3 short names ("C:\\PROGRA~1\\...") when the path contains a '~'
// and the target exists; anything else returns the input unchanged. Every
// path-based exemption and quarantined-path lookup compares string prefixes,
// so a short alias of the very same file would otherwise answer differently
// depending on which alias this event carries: a free path-evasion surface
// (a blocked quark at C:/Program Files/... resurrected as C:/PROGRA~1/...).
// Fails open to the raw input: GetLongPathNameW fails once the file is gone
// (delete/rename race), and those events are handled elsewhere.
static std::string expandShortDosPathUtf8(const std::string& sIn)
{
	if (sIn.size() < 3 || sIn[1] != ':' || sIn.find('~') == std::string::npos)
		return sIn;

	const int cchW = ::MultiByteToWideChar(CP_UTF8, 0, sIn.c_str(), -1, NULL, 0);
	if (cchW <= 0)
		return sIn;
	std::wstring ws(static_cast<size_t>(cchW), 0);
	::MultiByteToWideChar(CP_UTF8, 0, sIn.c_str(), -1, &ws[0], cchW);
	if (!ws.empty() && ws.back() == L'\0')
		ws.pop_back();

	wchar_t szLong[MAX_PATH * 4] = {};
	const DWORD cchLong = ::GetLongPathNameW(ws.c_str(), szLong, static_cast<DWORD>(std::size(szLong)));
	if (cchLong == 0 || cchLong >= std::size(szLong))
		return sIn;

	const int cchA = ::WideCharToMultiByte(CP_UTF8, 0, szLong, -1, NULL, 0, NULL, NULL);
	if (cchA <= 0)
		return sIn;
	std::string sOut(static_cast<size_t>(cchA), 0);
	::WideCharToMultiByte(CP_UTF8, 0, szLong, -1, &sOut[0], cchA, NULL, NULL);
	if (!sOut.empty() && sOut.back() == '\0')
		sOut.pop_back();
	return sOut;
}

std::string DetectionNotifier::NtPathToDosPathString(const std::string& sNt)
{
	if (sNt.empty())
		return sNt;

	std::string sClean = sNt;
	if (sClean.rfind("\\??\\", 0) == 0)
		sClean = sClean.substr(4);
	else if (sClean.rfind("\\\\?\\", 0) == 0)
		sClean = sClean.substr(4);

	// Fast path: if already a valid DOS path (e.g. "C:\..."), return directly
	if (sClean.size() >= 3 && isalpha(static_cast<unsigned char>(sClean[0])) && sClean[1] == ':' && (sClean[2] == '\\' || sClean[2] == '/'))
		return expandShortDosPathUtf8(sClean);

	int cchW = ::MultiByteToWideChar(CP_UTF8, 0, sClean.c_str(), -1, NULL, 0);
	if (cchW <= 0)
		return sClean;

	std::wstring wsNt(static_cast<size_t>(cchW), 0);
	::MultiByteToWideChar(CP_UTF8, 0, sClean.c_str(), -1, &wsNt[0], cchW);
	if (!wsNt.empty() && wsNt.back() == L'\0')
		wsNt.pop_back();

	if (wsNt.find(L'%') != std::wstring::npos)
	{
		wchar_t szExp[MAX_PATH * 2] = {};
		if (::ExpandEnvironmentStringsW(wsNt.c_str(), szExp, static_cast<DWORD>(std::size(szExp))) > 0)
			wsNt = szExp;
	}

	// Drive letter -> device map ("C:" -> "\Device\HarddiskVolume3"). It was
	// rebuilt with GetLogicalDriveStrings + a QueryDosDevice per drive on every
	// call, and this runs several times per event. Now it is read once and
	// again only after c_driveMapMaxAge, or when a device path matches no
	// drive (a volume mounted since), at most once per c_driveMapMinRefresh.
	using DriveMap = std::vector<std::pair<std::wstring, std::wstring>>; // device, "X:"
	static std::mutex s_mtxDriveMap;
	static std::shared_ptr<const DriveMap> s_driveMap;
	static ULONGLONG s_driveMapAt = 0;
	constexpr ULONGLONG c_driveMapMaxAge = 60 * 1000;
	constexpr ULONGLONG c_driveMapMinRefresh = 2 * 1000;

	auto buildDriveMap = []() {
		auto map = std::make_shared<DriveMap>();
		wchar_t sDrives[27 * 4] = {};
		if (::GetLogicalDriveStringsW(DWORD(std::size(sDrives)), sDrives) == 0)
			return map;
		for (wchar_t* sDrv = sDrives; sDrv[0]; sDrv += 4)
		{
			sDrv[2] = 0;
			wchar_t szTarget[MAX_PATH] = {};
			if (::QueryDosDeviceW(sDrv, szTarget, MAX_PATH) > 0)
				map->emplace_back(std::wstring(szTarget), std::wstring(sDrv, 2));
		}
		return map;
	};
	auto lookup = [&wsNt](const DriveMap& map, std::wstring& wsOut) {
		for (const auto& [wsDevice, wsDrive] : map)
		{
			if (wsNt.compare(0, wsDevice.size(), wsDevice) == 0 &&
				(wsNt.size() == wsDevice.size() || wsNt[wsDevice.size()] == L'\\'))
			{
				wsOut = wsDrive + wsNt.substr(wsDevice.size());
				return true;
			}
		}
		return false;
	};

	std::shared_ptr<const DriveMap> map;
	const ULONGLONG nNow = ::GetTickCount64();
	{
		std::lock_guard<std::mutex> lock(s_mtxDriveMap);
		if (!s_driveMap || nNow - s_driveMapAt > c_driveMapMaxAge)
		{
			s_driveMap = buildDriveMap();
			s_driveMapAt = nNow;
		}
		map = s_driveMap;
	}

	std::wstring wsRes;
	bool fFound = lookup(*map, wsRes);
	if (!fFound)
	{
		std::lock_guard<std::mutex> lock(s_mtxDriveMap);
		if (nNow - s_driveMapAt > c_driveMapMinRefresh)
		{
			s_driveMap = buildDriveMap();
			s_driveMapAt = nNow;
		}
		map = s_driveMap;
	}
	if (!fFound)
		fFound = lookup(*map, wsRes);
	if (!fFound)
		return sClean;

	int cchA = ::WideCharToMultiByte(CP_UTF8, 0, wsRes.c_str(), -1, NULL, 0, NULL, NULL);
	if (cchA <= 0)
		return sClean;
	std::string sRes(static_cast<size_t>(cchA), 0);
	::WideCharToMultiByte(CP_UTF8, 0, wsRes.c_str(), -1, &sRes[0], cchA, NULL, NULL);
	if (!sRes.empty() && sRes.back() == '\0')
		sRes.pop_back();
	return expandShortDosPathUtf8(sRes);
}

//
// Shell link restore (policy event fields "shellLinkRestore*"): rewrites a hijacked
// shortcut to the executable of a clean registered start command instead of
// quarantining it. Every input comes from the rule:
//   shellLinkRestore            the settings (ptm browserShortcut.restore):
//       startMenuInternetKey    registry key holding the start commands,
//       commandSubKey           command key under each entry,
//       hives                   where to look, in order: HKLM64 / HKLM32 / HKU,
//       backupFolder, backupName  original copied first; {time} {name} filled in,
//       lockAttributes          cleared when the file refuses to be overwritten,
//       rewrite                 clearArguments, iconFromTarget, iconIndex,
//                               workingDirectoryFromTarget,
//       log                     prefix, restored, noCleanCommand ({path} {exe} {backup});
//   shellLinkRestoreKeys        wildcard patterns: the browser's entries (matched
//                               on <key>\<entry>\<commandSubKey>),
//   shellLinkRestoreExes        wildcard patterns a clean command's executable
//                               must match,
//   shellLinkRestoreUrlMarkers  wildcard patterns a clean command must not match.
// Returns false (the caller then quarantines as usual) when an input is missing,
// no clean command exists, or the shortcut cannot be backed up and rewritten.
//
namespace {

bool wildcardMatchI(const std::wstring& pattern, const std::wstring& text)
{
	size_t p = 0, t = 0, star = std::wstring::npos, mark = 0;
	while (t < text.size())
	{
		if (p < pattern.size() && (pattern[p] == L'?' || ::towlower(pattern[p]) == ::towlower(text[t])))
		{
			++p;
			++t;
		}
		else if (p < pattern.size() && pattern[p] == L'*')
		{
			star = p++;
			mark = t;
		}
		else if (star != std::wstring::npos)
		{
			p = star + 1;
			t = ++mark;
		}
		else
			return false;
	}
	while (p < pattern.size() && pattern[p] == L'*')
		++p;
	return p == pattern.size();
}

bool matchesAny(const std::vector<std::wstring>& patterns, const std::wstring& text)
{
	for (const auto& pat : patterns)
		if (wildcardMatchI(pat, text))
			return true;
	return false;
}

std::vector<std::wstring> eventStrings(const Variant& vEvent, const char* key)
{
	std::vector<std::wstring> out;
	if (!vEvent.has(key))
		return out;
	Variant v = vEvent[key];
	if (v.isSequenceLike())
	{
		for (const auto& item : v)
			out.push_back(string::convertUtf8ToWChar(std::string(item)));
	}
	else if (v.isString())
		out.push_back(string::convertUtf8ToWChar(std::string(v)));
	return out;
}

std::wstring eventString(const Variant& vEvent, const char* key)
{
	if (!vEvent.has(key) || !vEvent[key].isString())
		return {};
	return string::convertUtf8ToWChar(std::string(vEvent[key]));
}

std::wstring expandEnvW(const std::wstring& s)
{
	wchar_t buf[MAX_PATH * 4] = {};
	DWORD n = ::ExpandEnvironmentStringsW(s.c_str(), buf, static_cast<DWORD>(std::size(buf)));
	return (n > 0 && n <= std::size(buf)) ? std::wstring(buf) : s;
}

std::wstring readDefaultValue(HKEY root, const std::wstring& subKey, REGSAM view)
{
	HKEY h = nullptr;
	if (::RegOpenKeyExW(root, subKey.c_str(), 0, KEY_QUERY_VALUE | view, &h) != ERROR_SUCCESS)
		return {};
	wchar_t buf[2048] = {};
	DWORD cb = sizeof(buf) - sizeof(wchar_t);
	DWORD type = 0;
	std::wstring out;
	if (::RegQueryValueExW(h, nullptr, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS
		&& (type == REG_SZ || type == REG_EXPAND_SZ))
		out = buf;
	::RegCloseKey(h);
	return out;
}

std::vector<std::wstring> enumSubKeys(HKEY root, const std::wstring& subKey, REGSAM view)
{
	std::vector<std::wstring> out;
	HKEY h = nullptr;
	if (::RegOpenKeyExW(root, subKey.c_str(), 0, KEY_ENUMERATE_SUB_KEYS | view, &h) != ERROR_SUCCESS)
		return out;
	for (DWORD i = 0;; ++i)
	{
		wchar_t name[256] = {};
		DWORD cch = static_cast<DWORD>(std::size(name));
		LONG r = ::RegEnumKeyExW(h, i, name, &cch, nullptr, nullptr, nullptr, nullptr);
		if (r == ERROR_NO_MORE_ITEMS)
			break;
		if (r == ERROR_SUCCESS)
			out.emplace_back(name);
	}
	::RegCloseKey(h);
	return out;
}

/// The executable a command line starts (quoted, or up to ".exe").
std::wstring commandExecutable(const std::wstring& cmd)
{
	size_t b = cmd.find_first_not_of(L" \t");
	if (b == std::wstring::npos)
		return {};
	std::wstring exe;
	if (cmd[b] == L'"')
	{
		size_t q = cmd.find(L'"', b + 1);
		exe = cmd.substr(b + 1, q == std::wstring::npos ? std::wstring::npos : q - b - 1);
	}
	else
	{
		std::wstring l = cmd.substr(b);
		for (auto& c : l)
			c = static_cast<wchar_t>(::towlower(c));
		size_t e = l.find(L".exe");
		exe = cmd.substr(b, e == std::wstring::npos ? cmd.find(L' ', b) - b : e + 4);
	}
	return expandEnvW(exe);
}

/// The executable of the first clean start command the rule's patterns select,
/// looking in the configured hives in order.
std::wstring findCleanStartExecutable(const std::vector<std::wstring>& hives, const std::wstring& root,
	const std::wstring& commandSubKey, const std::vector<std::wstring>& keyPatterns,
	const std::vector<std::wstring>& exePatterns, const std::vector<std::wstring>& urlMarkers)
{
	auto tryRoot = [&](HKEY hive, const std::wstring& prefix, REGSAM view) -> std::wstring {
		const std::wstring base = prefix + root;
		for (const auto& entry : enumSubKeys(hive, base, view))
		{
			const std::wstring key = base + L"\\" + entry + L"\\" + commandSubKey;
			if (!matchesAny(keyPatterns, key))
				continue;
			const std::wstring cmd = readDefaultValue(hive, key, view);
			if (cmd.empty() || matchesAny(urlMarkers, cmd))
				continue;
			const std::wstring exe = commandExecutable(cmd);
			if (exe.empty() || !matchesAny(exePatterns, exe)
				|| ::GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES)
				continue;
			return exe;
		}
		return {};
	};

	for (const auto& hiveName : hives)
	{
		std::wstring exe;
		if (_wcsicmp(hiveName.c_str(), L"HKLM64") == 0)
			exe = tryRoot(HKEY_LOCAL_MACHINE, L"", KEY_WOW64_64KEY);
		else if (_wcsicmp(hiveName.c_str(), L"HKLM32") == 0)
			exe = tryRoot(HKEY_LOCAL_MACHINE, L"", KEY_WOW64_32KEY);
		else if (_wcsicmp(hiveName.c_str(), L"HKU") == 0)
		{
			for (const auto& user : enumSubKeys(HKEY_USERS, L"", 0))
			{
				exe = tryRoot(HKEY_USERS, user + L"\\", 0);
				if (!exe.empty())
					break;
			}
		}
		if (!exe.empty())
			return exe;
	}
	return {};
}

/// Fills {placeholder}s of a configured text.
std::wstring fillTemplate(std::wstring text, std::initializer_list<std::pair<const wchar_t*, std::wstring>> values)
{
	for (const auto& [key, value] : values)
	{
		const std::wstring k(key);
		for (size_t pos = text.find(k); pos != std::wstring::npos; pos = text.find(k, pos + value.size()))
			text.replace(pos, k.size(), value);
	}
	return text;
}

bool eventBool(const Variant& v, const char* key)
{
	if (!v.has(key))
		return false;
	try
	{
		const Variant b = v[key];
		return b.getType() == variant::ValueType::Boolean && static_cast<bool>(b);
	}
	catch (...)
	{
		return false;
	}
}

bool restoreShellLinkFromEvent(const Variant& vEvent, const std::string& sTargetPath)
{
	if (!vEvent.has("shellLinkRestore") || !vEvent["shellLinkRestore"].isDictionaryLike())
		return false;
	const Variant vR = vEvent["shellLinkRestore"];
	const std::wstring root = eventString(vR, "startMenuInternetKey");
	const std::wstring commandSubKey = eventString(vR, "commandSubKey");
	const auto hives = eventStrings(vR, "hives");
	const std::wstring backupFolder = expandEnvW(eventString(vR, "backupFolder"));
	const std::wstring backupName = eventString(vR, "backupName");
	const auto keyPatterns = eventStrings(vEvent, "shellLinkRestoreKeys");
	const auto exePatterns = eventStrings(vEvent, "shellLinkRestoreExes");
	const auto urlMarkers = eventStrings(vEvent, "shellLinkRestoreUrlMarkers");
	if (root.empty() || commandSubKey.empty() || hives.empty() || keyPatterns.empty() || exePatterns.empty()
		|| backupFolder.empty() || backupName.empty())
		return false;

	DWORD lockAttributes = 0;
	for (const auto& a : eventStrings(vR, "lockAttributes"))
	{
		if (_wcsicmp(a.c_str(), L"readonly") == 0) lockAttributes |= FILE_ATTRIBUTE_READONLY;
		else if (_wcsicmp(a.c_str(), L"hidden") == 0) lockAttributes |= FILE_ATTRIBUTE_HIDDEN;
		else if (_wcsicmp(a.c_str(), L"system") == 0) lockAttributes |= FILE_ATTRIBUTE_SYSTEM;
	}
	const Variant vRewrite = vR.has("rewrite") ? Variant(vR["rewrite"]) : Variant(Dictionary());
	const bool clearArguments = eventBool(vRewrite, "clearArguments");
	const bool iconFromTarget = eventBool(vRewrite, "iconFromTarget");
	const bool workDirFromTarget = eventBool(vRewrite, "workingDirectoryFromTarget");
	int iconIndex = 0;
	if (vRewrite.has("iconIndex"))
		try { iconIndex = static_cast<int>(static_cast<int64_t>(vRewrite["iconIndex"])); } catch (...) {}
	const Variant vLog = vR.has("log") ? Variant(vR["log"]) : Variant(Dictionary());
	const std::wstring logPrefix = eventString(vLog, "prefix");

	const std::wstring exe = findCleanStartExecutable(hives, root, commandSubKey, keyPatterns, exePatterns, urlMarkers);
	const std::wstring lnk = string::convertUtf8ToWChar(DetectionNotifier::NtPathToDosPathString(sTargetPath));
	if (exe.empty())
	{
		const std::wstring msg = eventString(vLog, "noCleanCommand");
		if (!msg.empty())
			LOGLVL(Critical, string::convertWCharToUtf8(logPrefix + fillTemplate(msg, { { L"{path}", lnk } })));
		return false;
	}

	// Back up the original first.
	const int mk = ::SHCreateDirectoryExW(nullptr, backupFolder.c_str(), nullptr);
	if (mk != ERROR_SUCCESS && mk != ERROR_ALREADY_EXISTS && mk != ERROR_FILE_EXISTS)
		return false;
	const size_t slash = lnk.find_last_of(L"\\/");
	const std::wstring backup = backupFolder + L"\\" + fillTemplate(backupName, {
		{ L"{time}", std::to_wstring(std::chrono::duration_cast<std::chrono::seconds>(
			std::chrono::system_clock::now().time_since_epoch()).count()) },
		{ L"{name}", slash == std::wstring::npos ? lnk : lnk.substr(slash + 1) } });
	if (!::CopyFileW(lnk.c_str(), backup.c_str(), FALSE))
		return false;

	thread_local const HRESULT hrCom = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
	if (FAILED(hrCom) && hrCom != RPC_E_CHANGED_MODE)
		return false;
	IShellLinkW* pLink = nullptr;
	if (FAILED(::CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW,
		reinterpret_cast<void**>(&pLink))))
		return false;
	HRESULT hr = E_FAIL;
	IPersistFile* pFile = nullptr;
	if (SUCCEEDED(pLink->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&pFile))))
	{
		if (SUCCEEDED(pFile->Load(lnk.c_str(), STGM_READ)))
		{
			const size_t es = exe.find_last_of(L"\\/");
			const std::wstring exeDir = es == std::wstring::npos ? std::wstring() : exe.substr(0, es);
			pLink->SetPath(exe.c_str());
			if (clearArguments)
				pLink->SetArguments(L"");
			if (iconFromTarget)
				pLink->SetIconLocation(exe.c_str(), iconIndex);
			if (workDirFromTarget)
				pLink->SetWorkingDirectory(exeDir.c_str());
			hr = pFile->Save(lnk.c_str(), TRUE);
			if (FAILED(hr) && lockAttributes != 0)
			{
				const DWORD attrs = ::GetFileAttributesW(lnk.c_str());
				if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & lockAttributes))
				{
					::SetFileAttributesW(lnk.c_str(), attrs & ~lockAttributes);
					hr = pFile->Save(lnk.c_str(), TRUE);
				}
			}
		}
		pFile->Release();
	}
	pLink->Release();
	if (FAILED(hr))
		return false;

	const std::wstring msg = eventString(vLog, "restored");
	if (!msg.empty())
		LOGLVL(Critical, string::convertWCharToUtf8(logPrefix + fillTemplate(msg,
			{ { L"{path}", lnk }, { L"{exe}", exe }, { L"{backup}", backup } })));
	return true;
}

} // namespace

void DetectionNotifier::loadPersistentMalwareDb()
{
	std::scoped_lock lock(s_mtxMalwareDb);
	if (s_bMalwareDbLoaded.load())
		return;

	HANDLE hDev = ::CreateFileW(L"\\\\.\\{157980D8-09B4-4580-B8B6-D32971D056DA}", 
		GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 
		NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

	struct COM_BLOCK_MSG {
		ULONG msgType;
		ULONG pid;
		ULONGLONG gid;
		WCHAR path[520];
		WCHAR quarantinePath[520];
	};
	DWORD IOCTL_OWLY = (0x00000022 << 16) | (0 << 14) | (0x921 << 2) | 0;

	for (const auto* szDir : c_szMalwareDbDirs)
	{
		std::wstring wsDb = std::wstring(szDir) + L"\\" + c_szMalwareDbFile;
		std::ifstream ifs(wsDb);
		if (ifs.is_open())
		{
			std::string line;
			while (std::getline(ifs, line))
			{
				if (line.empty() || line[0] == '#')
					continue;
				size_t sep1 = line.find('|');
				if (sep1 != std::string::npos)
				{
					std::string h = line.substr(0, sep1);
					std::string p = line.substr(sep1 + 1);
					size_t sep2 = p.find('|');
					if (sep2 != std::string::npos)
						p = p.substr(0, sep2);
					if (!h.empty())
						s_quarantinedHashes.insert(toLowerStr(h));
					if (!p.empty())
					{
						s_quarantinedPaths.insert(toLowerStr(p));
						if (hDev != INVALID_HANDLE_VALUE)
						{
							COM_BLOCK_MSG blockMsg = {0};
							blockMsg.msgType = 11; // MESSAGE_ADD_BLOCK_PATH
							if (::MultiByteToWideChar(CP_UTF8, 0, p.c_str(), -1, blockMsg.path, 519) > 0)
							{
								DWORD retBytes = 0;
								uint32_t output = 0;
								::DeviceIoControl(hDev, IOCTL_OWLY, &blockMsg, sizeof(blockMsg), &output, sizeof(output), &retBytes, NULL);
							}
						}
					}
				}
				else
				{
					s_quarantinedPaths.insert(toLowerStr(line));
				}
			}
		}
	}

	if (hDev != INVALID_HANDLE_VALUE)
		::CloseHandle(hDev);

	s_bMalwareDbLoaded.store(true);
}

void DetectionNotifier::recordMalwareDetection(const std::string& sPath, const std::string& sHash)
{
	if (sPath.empty() && sHash.empty())
		return;

	std::string sDos = NtPathToDosPathString(sPath);
	std::string sLowerPath = toLowerStr(sDos);
	std::string sLowerHash = toLowerStr(sHash);

	{
		std::scoped_lock lock(s_mtxMalwareDb);
		if (!sLowerPath.empty())
			s_quarantinedPaths.insert(sLowerPath);
		if (!sLowerHash.empty())
			s_quarantinedHashes.insert(sLowerHash);
	}

	// Blacklist and block the malware file path in the edrdrv kernel driver minifilter
	if (!sDos.empty())
	{
		HANDLE hDevBlock = ::CreateFileW(L"\\\\.\\{157980D8-09B4-4580-B8B6-D32971D056DA}", 
			GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 
			NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
		if (hDevBlock != INVALID_HANDLE_VALUE)
		{
			struct COM_BLOCK_MSG {
				ULONG msgType;
				ULONG pid;
				ULONGLONG gid;
				WCHAR path[520];
				WCHAR quarantinePath[520];
			};
			
			COM_BLOCK_MSG blockMsg = {0};
			blockMsg.msgType = 11; // MESSAGE_ADD_BLOCK_PATH
			
			if (::MultiByteToWideChar(CP_UTF8, 0, sDos.c_str(), -1, blockMsg.path, 519) > 0)
			{
				DWORD retBytes = 0;
				uint32_t output = 0;
				DWORD IOCTL_OWLY = (0x00000022 << 16) | (0 << 14) | (0x921 << 2) | 0;
				if (::DeviceIoControl(hDevBlock, IOCTL_OWLY, &blockMsg, sizeof(blockMsg), &output, sizeof(output), &retBytes, NULL))
				{
					LOGLVL(Critical, FMT("detnotif: successfully added malware path to kernel driver block list <" << sDos << ">"));
				}
			}
			::CloseHandle(hDevBlock);
		}
	}

	::CreateDirectoryW(L"C:\\ProgramData\\HydraDragonBackups", NULL);
	::CreateDirectoryW(L"C:\\ProgramData\\edrsvc", NULL);

	for (const auto* szDir : c_szMalwareDbDirs)
	{
		std::wstring wsDb = std::wstring(szDir) + L"\\" + c_szMalwareDbFile;
		std::ofstream ofs(wsDb, std::ios::app);
		if (ofs.is_open())
		{
			auto now = std::chrono::duration_cast<std::chrono::seconds>(
				std::chrono::system_clock::now().time_since_epoch()).count();
			ofs << sLowerHash << "|" << sLowerPath << "|" << now << "\n";
		}
	}
}

bool DetectionNotifier::isKnownMalware(const std::string& sPath, const std::string& sHash)
{
	if (!s_bMalwareDbLoaded.load())
		loadPersistentMalwareDb();

	std::scoped_lock lock(s_mtxMalwareDb);
	if (!sHash.empty() && s_quarantinedHashes.count(toLowerStr(sHash)) > 0)
		return true;

	if (!sPath.empty())
	{
		std::string sDos = NtPathToDosPathString(sPath);
		if (s_quarantinedPaths.count(toLowerStr(sDos)) > 0)
			return true;
	}

	return false;
}

std::atomic<bool> DetectionNotifier::s_enableCloud{true};
std::atomic<bool> DetectionNotifier::s_cloudFirst{true};
std::atomic<int> DetectionNotifier::s_cleanVerdict{1};
std::atomic<int> DetectionNotifier::s_malwareVerdict{2};
std::atomic<int> DetectionNotifier::s_unknownVerdictDefault{0};
std::atomic<int> DetectionNotifier::s_unknownAnswerCacheSeconds{0};
std::atomic<int> DetectionNotifier::s_flsAnswerCacheSeconds{7200};
std::atomic<int> DetectionNotifier::s_unknownReputationVerdict{3};
std::atomic<int> DetectionNotifier::s_staticUnknownVerdict{4};

// Script hosts / script extensions (scanner.scriptInterpreters / scriptExtensions).
// The defaults apply only when edrsvc.cfg has no list.
static std::mutex s_mtxScriptLists;
static std::vector<std::wstring> s_scriptInterpreters = {
	L"cmd.exe", L"powershell.exe", L"powershell_ise.exe", L"pwsh.exe",
	L"wscript.exe", L"cscript.exe", L"mshta.exe",
	L"python.exe", L"pythonw.exe", L"py.exe", L"pyw.exe", L"py3.exe",
	L"node.exe", L"perl.exe", L"ruby.exe", L"php.exe" };
static std::vector<std::wstring> s_scriptExtensions = {
	L"cmd", L"bat", L"ps1", L"psm1", L"psd1", L"vbs", L"vbe", L"js", L"jse",
	L"wsf", L"wsh", L"hta", L"sct", L"py", L"pyw", L"pl", L"rb", L"php" };
static std::vector<std::wstring> s_cmdlineScanNames = {
	L"cmd.exe=cmd", L"powershell.exe=ps1", L"powershell_ise.exe=ps1", L"pwsh.exe=ps1",
	L"wscript.exe=vbs", L"cscript.exe=vbs", L"mshta.exe=hta",
	L"python.exe=py", L"pythonw.exe=py", L"py.exe=py", L"pyw.exe=py", L"py3.exe=py",
	L"node.exe=js", L"perl.exe=pl", L"ruby.exe=rb", L"php.exe=php" };

std::vector<std::wstring> DetectionNotifier::getScriptInterpreters()
{
	std::lock_guard<std::mutex> lock(s_mtxScriptLists);
	return s_scriptInterpreters;
}

std::vector<std::wstring> DetectionNotifier::getScriptExtensions()
{
	std::lock_guard<std::mutex> lock(s_mtxScriptLists);
	return s_scriptExtensions;
}

std::vector<std::wstring> DetectionNotifier::getCmdlineScanNames()
{
	std::lock_guard<std::mutex> lock(s_mtxScriptLists);
	return s_cmdlineScanNames;
}
std::vector<int> DetectionNotifier::s_unknownVerdicts{0, 3, 4};
std::mutex DetectionNotifier::s_unknownVerdictsMtx;

bool DetectionNotifier::isUnknownVerdict(int v)
{
	{
		std::lock_guard<std::mutex> lock(s_unknownVerdictsMtx);
		for (int uv : s_unknownVerdicts)
		{
			if (v == uv) return true;
		}
	}
	return (v != s_cleanVerdict.load(std::memory_order_relaxed) &&
	        v != s_malwareVerdict.load(std::memory_order_relaxed));
}

void DetectionNotifier::loadScannerConfigFromCfg(const std::string& content)
{
	auto extractInt = [](const std::string& s, const std::string& key, int def) -> int {
		size_t kp = s.find("\"" + key + "\"");
		if (kp == std::string::npos) return def;
		size_t colon = s.find(':', kp);
		if (colon == std::string::npos) return def;
		size_t num = s.find_first_of("0123456789-", colon);
		if (num == std::string::npos) return def;
		return std::atoi(s.c_str() + num);
	};
	auto extractBool = [](const std::string& s, const std::string& key, bool def) -> bool {
		size_t kp = s.find("\"" + key + "\"");
		if (kp == std::string::npos) return def;
		size_t colon = s.find(':', kp);
		if (colon == std::string::npos) return def;
		size_t vpos = s.find_first_not_of(" \t\r\n", colon + 1);
		if (vpos == std::string::npos) return def;
		if (s.compare(vpos, 4, "true") == 0) return true;
		if (s.compare(vpos, 5, "false") == 0) return false;
		return def;
	};

	s_enableCloud.store(extractBool(content, "enableCloud", true), std::memory_order_relaxed);
	s_cloudFirst.store(extractBool(content, "cloudFirst", true) || extractBool(content, "preferCloudScan", true), std::memory_order_relaxed);
	s_cleanVerdict.store(extractInt(content, "cleanVerdict", 1), std::memory_order_relaxed);
	s_malwareVerdict.store(extractInt(content, "malwareVerdict", 2), std::memory_order_relaxed);
	s_unknownVerdictDefault.store(extractInt(content, "unknownVerdictDefault", 0), std::memory_order_relaxed);
	s_unknownAnswerCacheSeconds.store((std::max)(0, extractInt(content, "unknownAnswerCacheSeconds", 0)), std::memory_order_relaxed);
	s_flsAnswerCacheSeconds.store((std::max)(0, extractInt(content, "flsAnswerCacheSeconds", 7200)), std::memory_order_relaxed);
	s_unknownReputationVerdict.store(extractInt(content, "unknownReputationVerdict", 3), std::memory_order_relaxed);
	s_staticUnknownVerdict.store(extractInt(content, "staticUnknownVerdict", 4), std::memory_order_relaxed);

	// String arrays: "key": [ "a", "b" ] -> lower-case wide strings.
	auto extractStringArray = [&content](const std::string& key, std::vector<std::wstring>& out) {
		size_t k = content.find("\"" + key + "\"");
		if (k == std::string::npos) return;
		size_t ob = content.find('[', k);
		size_t cb = ob == std::string::npos ? std::string::npos : content.find(']', ob);
		if (ob == std::string::npos || cb == std::string::npos) return;
		std::vector<std::wstring> res;
		size_t q = content.find('"', ob);
		while (q != std::string::npos && q < cb)
		{
			size_t e = content.find('"', q + 1);
			if (e == std::string::npos || e > cb) break;
			std::string item = content.substr(q + 1, e - q - 1);
			if (!item.empty())
			{
				std::wstring w(item.begin(), item.end());
				for (auto& c : w) c = (wchar_t)::towlower(c);
				res.push_back(std::move(w));
			}
			q = content.find('"', e + 1);
		}
		if (!res.empty())
		{
			std::lock_guard<std::mutex> lock(s_mtxScriptLists);
			out = std::move(res);
		}
	};
	extractStringArray("scriptInterpreters", s_scriptInterpreters);
	extractStringArray("scriptExtensions", s_scriptExtensions);
	extractStringArray("cmdlineScanNames", s_cmdlineScanNames);

	size_t kp = content.find("\"unknownVerdicts\"");
	if (kp != std::string::npos)
	{
		size_t ob = content.find('[', kp);
		size_t cb = content.find(']', ob);
		if (ob != std::string::npos && cb != std::string::npos)
		{
			std::string sub = content.substr(ob + 1, cb - ob - 1);
			std::vector<int> res;
			std::stringstream ss(sub);
			std::string item;
			while (std::getline(ss, item, ','))
			{
				size_t pos = item.find_first_of("0123456789-");
				if (pos != std::string::npos)
					res.push_back(std::atoi(item.c_str() + pos));
			}
			if (!res.empty())
			{
				std::lock_guard<std::mutex> lock(s_unknownVerdictsMtx);
				s_unknownVerdicts = std::move(res);
			}
		}
	}
}

//
//
//
// HydraDragonBackups holds RansomShield read-tee / pre-write copies created by
// edrdrv. They accumulated (439 entries after one test session) and were never
// pruned. Remove entries older than 48 hours at service start; detected_malware.db
// and the Shortcuts backup folder stay.
static void pruneOldBackupEntries(std::chrono::hours maxAge = std::chrono::hours(48))
{
	try
	{
		std::error_code ec;
		const std::filesystem::path root(L"C:\\ProgramData\\HydraDragonBackups");
		if (!std::filesystem::is_directory(root, ec) || ec)
			return;
		const auto now = std::filesystem::file_time_type::clock::now();
		size_t nRemoved = 0;
		for (const auto& entry : std::filesystem::directory_iterator(root, ec))
		{
			if (ec)
				break;
			const auto p = entry.path();
			const std::wstring name = p.filename().wstring();
			if (name == L"detected_malware.db" || name == L"Shortcuts")
				continue;
			std::error_code ec2;
			const auto t = entry.last_write_time(ec2);
			if (ec2 || now - t <= maxAge)
				continue;
			if (entry.is_directory(ec2) && !ec2)
			{
				std::filesystem::remove_all(p, ec2);
				if (!ec2)
					nRemoved++;
			}
			else if (!ec2)
			{
				std::filesystem::remove(p, ec2);
				if (!ec2)
					nRemoved++;
			}
		}
		if (nRemoved > 0)
			LOGLVL(Detailed, "detnotif: pruned " << nRemoved << " old HydraDragonBackups entries");
	}
	catch (...) {}
}

void DetectionNotifier::finalConstruct(Variant vConfig)
{
	TRACE_BEGIN;
	if (!vConfig.isDictionaryLike())
		error::InvalidArgument(SL, "finalConstruct() supports only dictionary as a parameter")
		.throwException();

	m_nMaxSize = vConfig.get("maxSize", m_nMaxSize);
	if (m_nMaxSize == 0)
		m_nMaxSize = 1;

	loadPersistentMalwareDb();
	pruneOldBackupEntries();
	// RansomShield (edrdrv) keeps writing read-tee/pre-write copies while the
	// service runs; prune hourly after startup too so the folder cannot grow to
	// hundreds of entries again within a day.
	{
		static std::atomic<bool> s_prunerStarted{ false };
		if (!s_prunerStarted.exchange(true))
		{
			std::thread([]()
			{
				for (;;)
				{
					std::this_thread::sleep_for(std::chrono::hours(1));
					pruneOldBackupEntries(std::chrono::hours(12));
				}
			}).detach();
		}
	}

	// Load scanner config from edrsvc.cfg if present. Next to edrsvc.exe first: the
	// service runs in system32, where the relative names never resolved. Read through
	// the config reader, since the installed copy is AES-packed.
	std::vector<std::filesystem::path> vCfgPaths;
	{
		wchar_t wsExe[MAX_PATH] = {};
		if (::GetModuleFileNameW(nullptr, wsExe, MAX_PATH) > 0)
		{
			std::filesystem::path exeDir = std::filesystem::path(wsExe).parent_path();
			vCfgPaths.push_back(exeDir / L"edrsvc.cfg");
			vCfgPaths.push_back(exeDir / L"data" / L"edrsvc.cfg");
			vCfgPaths.push_back(exeDir.parent_path() / L"data" / L"edrsvc.cfg");
		}
	}
	for (const auto* p : { "edrsvc.cfg", "data\\edrsvc.cfg", "..\\data\\edrsvc.cfg", "OpenEDR\\edrav2\\iprj\\edrsvc\\data\\edrsvc.cfg" })
		vCfgPaths.emplace_back(p);
	for (const auto& p : vCfgPaths)
	{
		std::string content = io::readConfigText(p);
		if (!content.empty())
		{
			loadScannerConfigFromCfg(content);
			break;
		}
	}

	TRACE_END("Error during configuration");
}

//
//
//
bool DetectionNotifier::isDetectionEvent(const Variant& vEvent)
{
	if (!vEvent.isDictionaryLike())
		return false;

	std::string sType = vEvent.get("type", std::string());
	std::string sEventType = vEvent.get("eventType", std::string());

	auto isRawTelemetryPrefix = [](const std::string& s) -> bool {
		if (s.empty())
			return false;
		if (s.compare(0, 2, "RP") == 0 || s.compare(0, 2, "RF") == 0 ||
		    s.compare(0, 2, "RR") == 0 || s.compare(0, 2, "RN") == 0 ||
		    s.compare(0, 2, "RE") == 0 || s.compare(0, 2, "RD") == 0 ||
		    s.compare(0, 2, "RB") == 0 || s.compare(0, 4, "LLE_") == 0)
		{
			return true;
		}
		return false;
	};

	// Raw telemetry events (RP, RF, RR, RN, RE, LLE) are NEVER detections
	if (isRawTelemetryPrefix(sType) || isRawTelemetryPrefix(sEventType))
	{
		return false;
	}

	// 1. Explicit detection type name (MLE_* or any custom policy output rule name)
	if (!sType.empty() || !sEventType.empty())
		return true;

	if (vEvent.has("threat") || vEvent.has("alert") || vEvent.has("detection"))
		return true;

	return false;
}

//
// Second-layer PUA or Malware registry cleanup (backstop for cases where
// revert_registry missed the key). Driven solely by the PTM
// "registryDeleteTarget" event field (abstractPath form produced by the
// event enricher, e.g. "%hklm%\software\gameo").
//
// Safety: never acts without that field; never deletes a hive root
// (empty subkey is refused); ERROR_FILE_NOT_FOUND counts as success
// (the key is already gone — exactly the backstop semantic).
//
static std::string toLowerAsciiLocal(const std::string& s)
{
	std::string out(s);
	for (std::string::iterator it = out.begin(); it != out.end(); ++it)
		*it = static_cast<char>(std::tolower(static_cast<unsigned char>(*it)));
	return out;
}

static std::wstring widenUtf8Local(const std::string& s)
{
	if (s.empty())
		return std::wstring();
	const int need = ::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, NULL, 0);
	if (need <= 0)
		return std::wstring();
	std::wstring out(static_cast<size_t>(need) - 1, L'\0');
	::MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, &out[0], need);
	return out;
}

static bool splitRegDeleteTarget(const std::string& sTarget, HKEY& hRoot, std::wstring& sSubKey)
{
	hRoot = nullptr;
	sSubKey.clear();

	std::string sLow = toLowerAsciiLocal(sTarget);
	// Trim surrounding whitespace.
	const char* ws = " \t\r\n";
	const std::string::size_type b = sLow.find_first_not_of(ws);
	if (b == std::string::npos)
		return false;
	const std::string::size_type e = sLow.find_last_not_of(ws);
	const std::string s = sLow.substr(b, e - b + 1);

	struct PrefixMap { const char* prefix; HKEY root; };
	static const PrefixMap maps[] = {
		{ "%hklm%\\", HKEY_LOCAL_MACHINE },
		{ "%hkcu%\\", HKEY_CURRENT_USER },
		{ "hkey_local_machine\\", HKEY_LOCAL_MACHINE },
		{ "hkey_current_user\\", HKEY_CURRENT_USER },
		{ "hkey_classes_root\\", HKEY_CLASSES_ROOT },
		{ "hkey_users\\", HKEY_USERS },
		{ "hkey_current_config\\", HKEY_CURRENT_CONFIG },
		{ "\\registry\\machine\\", HKEY_LOCAL_MACHINE },
		{ "\\registry\\user\\", HKEY_USERS },
	};

	std::string sRest;
	for (size_t i = 0; i < sizeof(maps) / sizeof(maps[0]); ++i)
	{
		const std::string pre(maps[i].prefix);
		if (s.compare(0, pre.size(), pre) == 0)
		{
			hRoot = maps[i].root;
			sRest = sTarget.substr(b + pre.size());
			break;
		}
	}
	if (hRoot == nullptr)
		return false;

	// Never allow deleting a hive root itself.
	std::string::size_type nb = sRest.find_first_not_of("\\");
	if (nb == std::string::npos)
		return false;
	sSubKey = widenUtf8Local(sRest.substr(nb));
	return !sSubKey.empty();
}

static bool deleteRegistryTreeKey(const std::string& sTarget)
{
	HKEY hRoot = nullptr;
	std::wstring sSubKey;
	if (!splitRegDeleteTarget(sTarget, hRoot, sSubKey))
	{
		LOGLVL(Critical, FMT("detnotif: refusing registry delete of unmapped/empty target <" << sTarget << ">"));
		return false;
	}
	const LSTATUS st = ::RegDeleteTreeW(hRoot, sSubKey.c_str());
	if (st == ERROR_SUCCESS)
	{
		LOGLVL(Critical, FMT("detnotif: deleted PUA or Malware registry key <" << sTarget << ">"));
		return true;
	}
	if (st == ERROR_FILE_NOT_FOUND)
	{
		LOGLVL(Critical, FMT("detnotif: PUA or Malware registry key already gone (revert_registry handled it) <" << sTarget << ">"));
		return true;
	}
	LOGLVL(Critical, FMT("detnotif: FAILED to delete PUA or Malware registry key <" << sTarget << "> err=" << st));
	return false;
}

//
// PUM revert: asks edrdrv to write back every registry value the GID (and the
// processes it started) changed, from the journal regmon keeps before each
// set/delete (MESSAGE_REVERT_REGISTRY_CHANGES). Restores the original value
// instead of deleting the key, so a PUM under Policies\System is undone
// without taking the user's own policies with it. Must run before the kill:
// the driver resolves the GID to its PIDs, which are gone after it.
//
static bool revertRegistryChangesForGid(uint64_t nGid)
{
	if (nGid == 0)
		return false;
	HANDLE hDev = ::CreateFileW(L"\\\\.\\{157980D8-09B4-4580-B8B6-D32971D056DA}",
		GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
		NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
	if (hDev == INVALID_HANDLE_VALUE)
	{
		LOGLVL(Critical, FMT("detnotif: Could not open edrdrv IOCTL device to revert registry for GID=" << nGid));
		return false;
	}
	struct COM_MESSAGE {
		ULONG msgType;
		ULONG pid;
		ULONGLONG gid;
		WCHAR path[520];
		WCHAR quarantinePath[520];
	};
	COM_MESSAGE msg = {0};
	msg.msgType = 8; // MESSAGE_REVERT_REGISTRY_CHANGES
	msg.gid = nGid;
	DWORD retBytes = 0;
	uint32_t output = 0;
	const DWORD IOCTL_OWLY = (0x00000022 << 16) | (0 << 14) | (0x921 << 2) | 0; // CTL_CODE(FILE_DEVICE_UNKNOWN, 0x921, METHOD_BUFFERED, FILE_ANY_ACCESS)
	const BOOL fOk = ::DeviceIoControl(hDev, IOCTL_OWLY, &msg, sizeof(msg), &output, sizeof(output), &retBytes, NULL);
	if (fOk)
		LOGLVL(Critical, FMT("detnotif: reverted registry changes (PUM) of GID=" << nGid << " via edrdrv IOCTL"));
	else
		LOGLVL(Critical, FMT("detnotif: FAILED to revert registry changes (PUM) of GID=" << nGid << " err=" << ::GetLastError()));
	::CloseHandle(hDev);
	return fOk != FALSE;
}

//
// PUM (Potentially Unwanted Modification) cloud check: the PTM policy only
// narrows WHICH registry writes are candidates (PUM_REGISTRY_CANDIDATE in
// ptm.local.src); the actual rule content - which value names, which values
// are safe - lives solely in the cloud's pum_registry_rules.yaml, matched by
// multron_server's check_registry_content and reached here through
// owlyshield_ransom.dll -> openedr_cloud.dll, the same bridge
// scanFileWithLocalEngines uses for file verdicts. Fails CLOSED: any
// missing export, bad JSON, or cloud error means "not PUM" - a candidate
// that cannot be confirmed must never be reverted.
static bool queryCloudPumVerdict(const std::string& sKeyPath, const std::string& sValueName,
	const std::string& sValueData, std::string& sThreatNameOut)
{
	sThreatNameOut.clear();
	HMODULE hOwly = getOwlyshieldModule();
	if (!hOwly) hOwly = getOwlyshieldModule();
	if (!hOwly)
	{
		LOGLVL(Critical, "detnotif: PUM cloud check: owlyshield_ransom.dll not loaded");
		return false;
	}

	typedef char* (*CheckRegContentFn)(const wchar_t*, uint32_t, const wchar_t*, uint32_t, const wchar_t*, uint32_t);
	typedef void (*FreeStringFn)(char*);
	auto fnCheck = (CheckRegContentFn)::GetProcAddress(hOwly, "owlyshield_check_registry_content");
	auto fnFree = (FreeStringFn)::GetProcAddress(hOwly, "owlyshield_free_string");
	if (!fnCheck)
	{
		LOGLVL(Critical, "detnotif: PUM cloud check: owlyshield_check_registry_content export missing");
		return false;
	}

	const std::wstring wsKey = widenUtf8Local(sKeyPath);
	const std::wstring wsValueName = widenUtf8Local(sValueName);
	const std::wstring wsValueData = widenUtf8Local(sValueData);

	char* pResult = fnCheck(
		wsKey.c_str(), static_cast<uint32_t>(wsKey.length()),
		wsValueName.c_str(), static_cast<uint32_t>(wsValueName.length()),
		wsValueData.c_str(), static_cast<uint32_t>(wsValueData.length()));
	if (!pResult)
	{
		LOGLVL(Critical, FMT("detnotif: PUM cloud check: no result for <" << sKeyPath << "\\" << sValueName << ">"));
		return false;
	}

	std::string sJson(pResult);
	if (fnFree)
		fnFree(pResult);

	// Minimal, dependency-free field pull (matches the compiled-rule-check
	// style already used in mode_compile.cpp): looking for exactly what
	// RegistryContentCheckReport serializes, never arbitrary JSON.
	const bool bIsPum = sJson.find("\"is_pum\":true") != std::string::npos
		|| sJson.find("\"is_pum\": true") != std::string::npos;
	if (bIsPum)
	{
		const std::string sKeyField = "\"threat_name\":\"";
		auto pos = sJson.find(sKeyField);
		if (pos == std::string::npos)
		{
			const std::string sKeyFieldSp = "\"threat_name\": \"";
			pos = sJson.find(sKeyFieldSp);
			if (pos != std::string::npos)
				pos += sKeyFieldSp.length();
		}
		else
		{
			pos += sKeyField.length();
		}
		if (pos != std::string::npos)
		{
			const auto end = sJson.find('"', pos);
			if (end != std::string::npos)
				sThreatNameOut = sJson.substr(pos, end - pos);
		}
		if (sThreatNameOut.empty())
			sThreatNameOut = "PUM.Optional.RegistryModification";
	}
	LOGLVL(Detailed, FMT("detnotif: PUM cloud check <" << sKeyPath << "\\" << sValueName << "> -> is_pum=" << bIsPum));
	return bIsPum;
}

//
//
//
//
//
// Reads the file once, feeding every chunk to fnChunk. false when the UTF-8
// path cannot be opened/read.
static bool readFileChunksUtf8(const std::string& sUtf8Path,
	const std::function<void(const char*, size_t)>& fnChunk, uint64_t* pReadUs = nullptr)
{
	try
	{
		if (sUtf8Path.empty())
			return false;
		int nWide = ::MultiByteToWideChar(CP_UTF8, 0, sUtf8Path.c_str(), -1, nullptr, 0);
		if (nWide <= 1)
			return false;
		std::wstring ws(static_cast<size_t>(nWide), L'\0');
		if (::MultiByteToWideChar(CP_UTF8, 0, sUtf8Path.c_str(), -1, &ws[0], nWide) <= 0)
			return false;
		ws.resize(static_cast<size_t>(nWide - 1));
		std::ifstream f(ws, std::ios::binary);
		if (!f)
			return false;
		constexpr size_t c_nReadChunk = 262144;
		std::unique_ptr<char[]> buf(new char[c_nReadChunk]);
		while (f)
		{
			const auto tRead0 = std::chrono::steady_clock::now();
			f.read(buf.get(), c_nReadChunk);
			if (pReadUs)
				*pReadUs += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
					std::chrono::steady_clock::now() - tRead0).count());
			std::streamsize n = f.gcount();
			if (n > 0)
				fnChunk(buf.get(), static_cast<size_t>(n));
		}
		return !f.bad();
	}
	catch (...) { return false; }
}

template<typename TDigest>
static std::string digestHex(const TDigest& h)
{
	static const char* kHex = "0123456789abcdef";
	std::string out;
	out.reserve(sizeof(h.byte) * 2);
	for (size_t i = 0; i < sizeof(h.byte); ++i)
	{
		unsigned char b = static_cast<unsigned char>(h.byte[i]);
		out.push_back(kHex[b >> 4]);
		out.push_back(kHex[b & 0xF]);
	}
	return out;
}

// Lowercase hex digest of a file with the given crypt::*::Hasher; empty
// string when the UTF-8 path cannot be opened/read.
template<typename THasher>
static std::string hashFileHexUtf8(const std::string& sUtf8Path)
{
	try
	{
		THasher hasher;
		if (!readFileChunksUtf8(sUtf8Path, [&hasher](const char* p, size_t n) { hasher.update(p, n); }))
			return {};
		return digestHex(hasher.finalize());
	}
	catch (...) { return {}; }
}

// FLS needs the SHA-1, the verdict cache and the engines key on SHA-256:
// both from one read of the file instead of two.
// pReadUs / pSha1Us / pSha256Us (optional) get the disk-read time and each
// digest's own time, so a slow hash step shows whether the disk or the CPU was slow.
static bool sha1AndSha256HexOfFileUtf8(const std::string& sUtf8Path, std::string& sSha1Out, std::string& sSha256Out,
	uint64_t* pReadUs = nullptr, uint64_t* pSha1Us = nullptr, uint64_t* pSha256Us = nullptr, uint64_t* pBytesOut = nullptr)
{
	sSha1Out.clear();
	sSha256Out.clear();
	if (pBytesOut)
		*pBytesOut = 0;
	try
	{
		using Clock = std::chrono::steady_clock;
		auto usSince = [](Clock::time_point t0) {
			return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - t0).count());
		};
		uint64_t nSha1Us = 0, nSha256Us = 0, nTotalBytes = 0;
		crypt::sha1::Hasher h1;
		crypt::sha256::Hasher h256;
		if (!readFileChunksUtf8(sUtf8Path, [&](const char* p, size_t n)
			{
				nTotalBytes += static_cast<uint64_t>(n);
				auto t0 = Clock::now();
				h1.update(p, n);
				nSha1Us += usSince(t0);
				t0 = Clock::now();
				h256.update(p, n);
				nSha256Us += usSince(t0);
			}, pReadUs))
			return false;
		auto t0 = Clock::now();
		sSha1Out = digestHex(h1.finalize());
		nSha1Us += usSince(t0);
		t0 = Clock::now();
		sSha256Out = digestHex(h256.finalize());
		nSha256Us += usSince(t0);
		if (pSha1Us) *pSha1Us += nSha1Us;
		if (pSha256Us) *pSha256Us += nSha256Us;
		if (pBytesOut) *pBytesOut = nTotalBytes;
		return true;
	}
	catch (...) { return false; }
}

// SHA-256 backs local verdict/malware matching and quarantine identities.
static std::string sha256HexOfFileUtf8(const std::string& sUtf8Path)
{
	return hashFileHexUtf8<crypt::sha256::Hasher>(sUtf8Path);
}

// The legacy FLS reputation protocol requires a 40-character SHA-1.
static std::string sha1HexOfFileUtf8(const std::string& sUtf8Path)
{
	return hashFileHexUtf8<crypt::sha1::Hasher>(sUtf8Path);
}

// Bulk-screen budget guard: files definitely above the cap skip the
// unbounded parts (full-file SHA1 + cloud lookup) and keep an Unknown row.
// The local engines below are self-capped (ML 64MB, ClamAV 100MB scan) and
// still run. Any lookup failure returns false (attempt as before).
static bool bulkHashOverBudget(const std::string& sUtf8Path)
{
	try
	{
		int nWide = ::MultiByteToWideChar(CP_UTF8, 0, sUtf8Path.c_str(), -1, nullptr, 0);
		if (nWide <= 1)
			return false;
		std::wstring ws(nWide - 1, L'\0');
		if (::MultiByteToWideChar(CP_UTF8, 0, sUtf8Path.c_str(), -1, &ws[0], nWide) <= 0)
			return false;
		WIN32_FILE_ATTRIBUTE_DATA fad = {};
		if (!::GetFileAttributesExW(ws.c_str(), GetFileExInfoStandard, &fad))
			return false;
		ULARGE_INTEGER size;
		size.LowPart = fad.nFileSizeLow;
		size.HighPart = fad.nFileSizeHigh;
		static const unsigned long long kBulkHashMaxBytes = 512ULL * 1024ULL * 1024ULL;
		return size.QuadPart > kBulkHashMaxBytes;
	}
	catch (...) { return false; }
}

// openedr_static.dll static-engine binding. Replaces the former
// owlyshield_ransom.dll owlyshield_scan_file_name path for file verdicts.
// Exports used:
//   int32_t openedr_static_init(const char* base_rules_dir);  // NULL => rules next to the DLL
//   char*   openedr_static_scan_file(const char* file_path);  // JSON report, heap-allocated
//   void    openedr_static_free_string(char* s);
// Report verdict mapping: "Malicious" -> 2, "Clean" -> 1,
// "Suspicious" -> 3, "Unknown" -> 4, and unavailable/errors -> 0.
// sNameOut receives the first detection name for display.
namespace {

typedef char* (*OpenedrScanFileFn)(const char*);
typedef char* (*OpenedrScanFileWithHashFn)(const char*, const char*, uint64_t);
typedef char* (*OpenedrScanBytesFn)(const uint8_t*, size_t, const char*);
typedef void (*OpenedrFreeStringFn)(char*);
// 1 once the engine has finished loading, 0 while it is still loading. Never
// blocks, so a caller can skip the engine and decide for itself.
typedef uint32_t (*OpenedrIsReadyFn)();
// Sigma / Hayabusa scan of the live Windows event logs. Optional: only the
// scheduled scan uses it, and it is the only thing that makes the engine load
// Hayabusa at all.
typedef char* (*OpenedrScanSystemEventsFn)();

struct OpenedrStaticBinding {
	HMODULE hDll = nullptr;
	OpenedrScanFileFn fnScanFile = nullptr;
	OpenedrScanFileWithHashFn fnScanFileWithHash = nullptr; // optional: skip second disk read in openedr_cloud
	OpenedrScanBytesFn fnScanBytes = nullptr; // optional (older DLLs lack it)
	OpenedrFreeStringFn fnFreeString = nullptr;
	OpenedrIsReadyFn fnIsReady = nullptr;
	OpenedrScanSystemEventsFn fnScanSystemEvents = nullptr;
	std::atomic<bool> ready{ false };
	std::atomic<bool> logged{ false };
};

static OpenedrStaticBinding s_openedr;
static std::mutex s_mtxOpenedrInit;
static ULONGLONG s_lastOpenedrInitAttempt = 0;
static std::atomic<DWORD> s_openedrLoadError{ ERROR_SUCCESS };

static void InitOpenedrStatic()
{
	std::lock_guard<std::mutex> lock(s_mtxOpenedrInit);
	if (s_openedr.ready.load())
		return;
	ULONGLONG now = ::GetTickCount64();
	if (s_lastOpenedrInitAttempt != 0 && now - s_lastOpenedrInitAttempt < 5000)
		return;
	s_lastOpenedrInitAttempt = now;
	DWORD loadError = ERROR_SUCCESS;
	HMODULE hDll = openedr_static::EnsureInitialized("file-scan", &loadError);
	if (!hDll)
	{
		s_openedrLoadError.store(loadError);
		return;
	}
	auto fnScan = reinterpret_cast<OpenedrScanFileFn>(::GetProcAddress(hDll, "openedr_static_scan_file"));
	auto fnScanWithHash = reinterpret_cast<OpenedrScanFileWithHashFn>(
		::GetProcAddress(hDll, "openedr_cloud_scan_file_with_hash"));
	if (!fnScanWithHash)
		fnScanWithHash = reinterpret_cast<OpenedrScanFileWithHashFn>(
			::GetProcAddress(hDll, "openedr_static_scan_file_with_hash"));
	auto fnScanBytes = reinterpret_cast<OpenedrScanBytesFn>(::GetProcAddress(hDll, "openedr_static_scan_bytes"));
	auto fnFree = reinterpret_cast<OpenedrFreeStringFn>(::GetProcAddress(hDll, "openedr_static_free_string"));
	auto fnReady = reinterpret_cast<OpenedrIsReadyFn>(
		::GetProcAddress(hDll, "openedr_static_is_ready"));
	auto fnSysEvents = reinterpret_cast<OpenedrScanSystemEventsFn>(
		::GetProcAddress(hDll, "openedr_static_scan_system_events"));
	if (!fnScan || !fnFree)
	{
		s_openedrLoadError.store(ERROR_PROC_NOT_FOUND);
		std::string missing;
		if (!fnScan) missing += " openedr_static_scan_file";
		if (!fnFree) missing += " openedr_static_free_string";
		openedr_static::WriteLog("exports-missing", "file-scan missing:" + missing);
		return;
	}
	s_openedr.hDll = hDll;
	s_openedr.fnScanFile = fnScan;
	s_openedr.fnScanFileWithHash = fnScanWithHash;
	s_openedr.fnScanBytes = fnScanBytes;
	if (!fnScanBytes)
	{
		openedr_static::WriteLog("export-optional-missing",
			"openedr_static_scan_bytes not present; command lines are not scanned");
	}
	s_openedr.fnFreeString = fnFree;
	s_openedr.fnIsReady = fnReady;
	s_openedr.fnScanSystemEvents = fnSysEvents;
	s_openedr.ready.store(true);
}

// --- openedr_static report JSON mini-reader --------------------------------
// libedr links no JSON library, so this extracts exactly the two fields the
// verdict path needs from the machine-generated serde_json report:
// top-level "verdict" and the first detection "name" inside "detections".
// String escapes (\" \\ \/ \b \f \n \r \t \uXXXX) are decoded; anything
// malformed yields false and the caller falls back to unknown (0).

// Parse a JSON string literal at *pp (must point at the opening quote).
// Advances *pp past the closing quote. Returns false on malformed input.
static bool ParseJsonString(const char*& p, const char* end, std::string& out)
{
	if (p >= end || *p != '"')
		return false;
	++p;
	out.clear();
	while (p < end)
	{
		char c = *p++;
		if (c == '"')
			return true;
		if (c != '\\')
		{
			out.push_back(c);
			continue;
		}
		if (p >= end)
			return false;
		char e = *p++;
		switch (e)
		{
		case '"': out.push_back('"'); break;
		case '\\': out.push_back('\\'); break;
		case '/': out.push_back('/'); break;
		case 'b': out.push_back('\b'); break;
		case 'f': out.push_back('\f'); break;
		case 'n': out.push_back('\n'); break;
		case 'r': out.push_back('\r'); break;
		case 't': out.push_back('\t'); break;
		case 'u':
		{
			if (end - p < 4)
				return false;
			unsigned cp = 0;
			for (int i = 0; i < 4; ++i)
			{
				char h = p[i];
				cp <<= 4;
				if (h >= '0' && h <= '9') cp |= static_cast<unsigned>(h - '0');
				else if (h >= 'a' && h <= 'f') cp |= static_cast<unsigned>(h - 'a' + 10);
				else if (h >= 'A' && h <= 'F') cp |= static_cast<unsigned>(h - 'A' + 10);
				else return false;
			}
			p += 4;
			if (cp < 0x80) out.push_back(static_cast<char>(cp));
			else if (cp < 0x800)
			{
				out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
				out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
			}
			else
			{
				out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
				out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
				out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
			}
			break;
		}
		default:
			return false;
		}
	}
	return false;
}

static void SkipJsonWs(const char*& p, const char* end)
{
	while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
		++p;
}

// Locate `"key"` at object depth wantDepth; on success keyEndPos is set past
// the key's closing quote. Strings (with escapes) are skipped so braces
// inside text (paths, details) can't corrupt depth tracking.
static bool FindJsonKey(const std::string& json, const char* key, int wantDepth, size_t startPos, size_t& keyEndPos)
{
	const char* end = json.data() + json.size();
	if (startPos >= json.size())
		return false;
	const char* p = json.data() + startPos;
	const size_t keyLen = strlen(key);
	int depth = 0;
	// Rebuild depth from the start so callers can resume mid-document.
	for (const char* q = json.data(); q < p;)
	{
		if (*q == '"')
		{
			++q;
			while (q < end && *q != '"')
				q += (*q == '\\' && q + 1 < end) ? 2 : 1;
			if (q < end) ++q;
		}
		else
		{
			if (*q == '{') ++depth;
			else if (*q == '}') --depth;
			++q;
		}
	}
	while (p < end)
	{
		if (*p == '"')
		{
			const char* ks = p;
			std::string lit;
			if (!ParseJsonString(p, end, lit))
				return false;
			if (depth == wantDepth && lit.size() == keyLen && lit == key)
			{
				keyEndPos = static_cast<size_t>(ks - json.data()) + keyLen + 2;
				return true;
			}
			continue;
		}
		if (*p == '{') ++depth;
		else if (*p == '}') --depth;
		++p;
	}
	return false;
}

// After FindJsonKey, expect ':' then a string value; decodes it into out.
static bool ReadJsonKeyString(const std::string& json, size_t keyEndPos, std::string& out)
{
	const char* p = json.data() + keyEndPos;
	const char* end = json.data() + json.size();
	SkipJsonWs(p, end);
	if (p >= end || *p != ':')
		return false;
	++p;
	SkipJsonWs(p, end);
	return ParseJsonString(p, end, out);
}

// "sha256_ms" of the last openedr_static_scan_file report on this thread (the
// cloud client's read + SHA-256 of the file); 0 when absent.
thread_local uint64_t t_nLastCloudSha256Ms = 0;

static uint64_t OpenedrReportSha256Ms(const std::string& json)
{
	size_t keyEnd = 0;
	if (!FindJsonKey(json, "sha256_ms", 1, 0, keyEnd))
		return 0;
	const char* p = json.data() + keyEnd;
	const char* end = json.data() + json.size();
	SkipJsonWs(p, end);
	if (p >= end || *p != ':')
		return 0;
	++p;
	SkipJsonWs(p, end);
	uint64_t n = 0;
	while (p < end && *p >= '0' && *p <= '9')
		n = n * 10 + static_cast<uint64_t>(*p++ - '0');
	return n;
}

static bool OpenedrReportVerdict(const std::string& json, std::string& verdictOut)
{
	size_t keyEnd = 0;
	return FindJsonKey(json, "verdict", 1, 0, keyEnd)
		&& ReadJsonKeyString(json, keyEnd, verdictOut);
}

static bool OpenedrReportFirstDetection(const std::string& json, std::string& nameOut)
{
	size_t detKeyEnd = 0;
	if (!FindJsonKey(json, "detections", 1, 0, detKeyEnd))
		return false;
	const char* p = json.data() + detKeyEnd;
	const char* end = json.data() + json.size();
	SkipJsonWs(p, end);
	if (p >= end || *p != ':')
		return false;
	++p;
	SkipJsonWs(p, end);
	if (p >= end || *p != '[')
		return false;
	size_t nameKeyEnd = 0;
	if (!FindJsonKey(json, "name", 2, static_cast<size_t>(p - json.data()), nameKeyEnd))
		return false;
	return ReadJsonKeyString(json, nameKeyEnd, nameOut);
}

static bool pathExistsUtf8(const std::string& sUtf8Path)
{
	if (sUtf8Path.empty())
		return false;
	int nWide = ::MultiByteToWideChar(CP_UTF8, 0, sUtf8Path.c_str(), -1, nullptr, 0);
	if (nWide <= 1)
		return false;
	std::wstring ws(static_cast<size_t>(nWide), L'\0');
	if (::MultiByteToWideChar(CP_UTF8, 0, sUtf8Path.c_str(), -1, &ws[0], nWide) <= 0)
		return false;
	ws.resize(static_cast<size_t>(nWide - 1));

	DWORD dwAttr = ::GetFileAttributesW(ws.c_str());
	if (dwAttr == INVALID_FILE_ATTRIBUTES)
	{
		DWORD err = ::GetLastError();
		if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND ||
			err == ERROR_INVALID_NAME || err == ERROR_BAD_NETPATH)
			return false;
	}
	return true;
}

// Paths that arrived before the engine finished loading.
//
// openedr_static used to be a hard gate: the first scan request initialised it
// inline and every other request parked until it was done, so nothing was
// reported at all during that window. The engine is now non-blocking, so a scan
// that arrives early is simply skipped - but skipping is not enough on its own.
// The verdict is deliberately not cached when it is unknown, so a file that
// produces further events gets retried by itself; a file that is written once
// and never touched again would not. These are the ones that would be lost, so
// they are remembered here and scanned again once the engine is up.
static std::mutex s_mtxPendingRescan;
static std::set<std::string> s_pendingRescan;
static std::atomic<bool> s_rescanWatcherStarted{ false };
// Bounded so a burst of events during a long load cannot grow this without end.
static constexpr size_t kMaxPendingRescan = 4096;

static int staticScanVerdictName(const std::string& sUtf8Path, std::string& sNameOut,
	const std::string& sPrecomputedSha256 = {}, uint64_t nPrecomputedSize = 0, bool fHasPrecomputed = false);
static void EngineRescanWatcher();

static bool openedrEngineReady()
{
	if (!s_openedr.ready.load() || !s_openedr.fnIsReady)
		return false;
	try
	{
		return s_openedr.fnIsReady() != 0;
	}
	catch (...)
	{
		return false;
	}
}

static void DeferEngineRescan(const std::string& sUtf8Path)
{
	{
		std::lock_guard<std::mutex> lock(s_mtxPendingRescan);
		if (s_pendingRescan.size() >= kMaxPendingRescan)
		{
			auto it = s_pendingRescan.begin();
			if (it != s_pendingRescan.end())
				s_pendingRescan.erase(it);
		}
		s_pendingRescan.insert(sUtf8Path);
	}

	// One watcher, ever. It exits once the engine is up and the list is drained.
	if (!s_rescanWatcherStarted.exchange(true))
	{
		try
		{
			std::thread(EngineRescanWatcher).detach();
		}
		catch (...)
		{
			s_rescanWatcherStarted.store(false);
		}
	}
}

// Re-scans whatever was skipped while the engine was loading. Runs off the
// enrichment pool, so it cannot block event processing.
static void EngineRescanWatcher()
{
	try
	{
		for (int i = 0; i < 600 && !openedrEngineReady(); ++i)   // 5 min cap
			::Sleep(500);

		if (!openedrEngineReady())
		{
			openedr_static::WriteLog("rescan-abandoned",
				"engine still not ready after 5 min; " +
				std::to_string(s_pendingRescan.size()) + " path(s) not rescanned");
			return;
		}

		for (;;)
		{
			std::string path;
			{
				std::lock_guard<std::mutex> lock(s_mtxPendingRescan);
				if (s_pendingRescan.empty())
					return;
				path = *s_pendingRescan.begin();
				s_pendingRescan.erase(s_pendingRescan.begin());
			}
			if (!pathExistsUtf8(path))
				continue;

			std::string sName;
			const int nVerdict = staticScanVerdictName(path, sName);
			// 2 = malicious, 3 = suspicious. A late finding is still a finding, so
			// record it the same way a live one is recorded rather than dropping it.
			if (nVerdict == 2 || nVerdict == 3)
			{
				LOGLVL(Critical, FMT("detnotif: late detection on <" << path << "> verdict=" << nVerdict << " name=" << sName << " (engine finished loading after the event was reported)"));
				DetectionNotifier::recordMalwareDetection(path, sha1HexOfFileUtf8(path));
			}
		}
	}
	catch (...)
	{
	}
}

// Static-engine verdict with human-readable cause (first detection name).
// Display-only (reputation screen): 1 clean, 2 malicious, 3 suspicious,
// 4 scanned/unknown, 0 unavailable or scan error. No cloud, no execution.
static int staticScanVerdictName(const std::string& sUtf8Path, std::string& sNameOut,
	const std::string& sPrecomputedSha256, uint64_t nPrecomputedSize, bool fHasPrecomputed)
{
	sNameOut.clear();
	if (sUtf8Path.empty())
		return 0;
	try
	{
		InitOpenedrStatic();
		if (!s_openedr.ready.load())
		{
			if (!s_openedr.logged.exchange(true))
			{
				LOGLVL(Critical, FMT("detnotif: openedr_static unavailable, Win32 error=" << s_openedrLoadError.load()));
				openedr_static::WriteLog("scan-unavailable", "file-scan unavailable; win32=" +
					std::to_string(s_openedrLoadError.load()) + "; path=" + sUtf8Path);
			}
			return 0;
		}

		// If the file path truly does not exist on disk, do not attempt or retry.
		if (!pathExistsUtf8(sUtf8Path))
		{
			openedr_static::WriteLog("scan-skipped", "path not found on disk: " + sUtf8Path);
			return 0;
		}

		// Retry up to 3 times if file is locked (sharing violation).
		for (int attempt = 1; attempt <= 3; ++attempt)
		{
			if (attempt > 1)
			{
				// Check again if the file disappeared during backoff.
				if (!pathExistsUtf8(sUtf8Path))
				{
					openedr_static::WriteLog("scan-result", "file=" + sUtf8Path + "; verdict=Error(gone)");
					return 0;
				}
				::Sleep(100);
			}

			openedr_static::WriteLog("scan-start", "file=" + sUtf8Path +
				(attempt > 1 ? "; attempt=" + std::to_string(attempt) + "/3" : ""));
			char* json = (fHasPrecomputed && s_openedr.fnScanFileWithHash && sPrecomputedSha256.size() == 64)
				? s_openedr.fnScanFileWithHash(sUtf8Path.c_str(), sPrecomputedSha256.c_str(), nPrecomputedSize)
				: s_openedr.fnScanFile(sUtf8Path.c_str());
			if (!json)
			{
				const DWORD error = ::GetLastError();
				openedr_static::WriteLog("scan-failed", "scan_file returned null; win32=" +
					std::to_string(error) + "; file=" + sUtf8Path);
				if (!pathExistsUtf8(sUtf8Path))
					return 0;
				if (attempt < 3)
					continue;
				return 0;
			}
		std::string report(json);
		t_nLastCloudSha256Ms += OpenedrReportSha256Ms(report);
		s_openedr.fnFreeString(json);
		std::string verdict;
		if (!OpenedrReportVerdict(report, verdict))
		{
			// The engine is still loading. Not an error: the scan is deferred, not
			// failed, and the verdict is not cached so the next event retries it
			// anyway. Remember the path for the watcher as well, because a file that
			// is written once would otherwise never be looked at.
			if (report.find("engine-loading") != std::string::npos)
			{
				if (!s_openedr.logged.exchange(true))
				{
					openedr_static::WriteLog("scan-deferred",
						"engine still loading; scans are deferred and re-run when it is ready");
				}
				DeferEngineRescan(sUtf8Path);
				return 0;
			}
			openedr_static::WriteLog("report-invalid", "missing/invalid verdict; bytes=" +
				std::to_string(report.size()) + "; file=" + sUtf8Path);
			return 0;
		}
			if (verdict == "Malicious" || verdict == "Suspicious")
			{
				std::string name;
				if (OpenedrReportFirstDetection(report, name) && !name.empty())
				{
					if (name.size() > 512)
						name.resize(512);
					sNameOut = name;
				}
				else
				{
					sNameOut = verdict == "Malicious"
						? "Malware.LocalDetection"
						: "Static.Suspicious";
				}
				openedr_static::WriteLog("scan-result", "file=" + sUtf8Path + "; verdict=" + verdict +
					"; detection=" + sNameOut);
				return verdict == "Malicious" ? 2 : 3;
			}
			if (verdict == "Clean")
			{
				openedr_static::WriteLog("scan-result", "file=" + sUtf8Path + "; verdict=Clean");
				return 1;
			}
			if (verdict == "Unknown")
			{
				openedr_static::WriteLog("scan-result", "file=" + sUtf8Path + "; verdict=Unknown");
				return 4;
			}
			// The cloud could not be asked (connection error, timeout): no
			// verdict, so the queued scan tries again later.
			if (verdict == "Deferred")
			{
				// The report is pretty-printed ("note": "..."), so read the key with
				// the whitespace-tolerant helpers; a plain "\"note\":\"" search never
				// matched and the reason was dropped from the log.
				std::string note;
				size_t noteKeyEnd = 0;
				if (FindJsonKey(report, "note", 1, 0, noteKeyEnd) &&
					ReadJsonKeyString(report, noteKeyEnd, note) && note.size() > 180)
					note.resize(180);
				openedr_static::WriteLog("scan-result", "file=" + sUtf8Path + "; verdict=Deferred" +
					(note.empty() ? "" : "; note=" + note));
				return 0;
			}
			// openedr_cloud says why: "Error(gone)", "Error(locked_or_gone)".
			// Comparing to "Error" alone sent those to "unrecognized verdict",
			// skipping the gone check and the locked retries below.
			if (verdict.rfind("Error", 0) == 0)
			{
				// If the file truly does not exist, do not retry!
				if (!pathExistsUtf8(sUtf8Path))
				{
					openedr_static::WriteLog("scan-result", "file=" + sUtf8Path + "; verdict=Error(gone)");
					return 0;
				}
				// File is on disk but locked: retry up to 3 times before giving up.
				if (attempt < 3)
				{
					openedr_static::WriteLog("scan-retry", "file=" + sUtf8Path + "; attempt=" +
						std::to_string(attempt) + "/3 (locked)");
					continue;
				}
				openedr_static::WriteLog("scan-result", "file=" + sUtf8Path + "; verdict=Error(locked_or_gone)");
				return 0;
			}
			openedr_static::WriteLog("report-invalid", "unrecognized verdict=" + verdict + "; file=" + sUtf8Path);
			return 0;
		}
		return 0;
	}
	catch (...)
	{
		openedr_static::WriteLog("scan-exception", "file-scan threw while scanning: " + sUtf8Path);
		return 0;
	}
}

} // namespace

struct CachedFileVerdict {
	int verdict = 0;
	std::string threatName;
	uint64_t size = 0;
	uint64_t mtime = 0;
	DetectionNotifier::CloudScanDetail detail; // what each cloud said
	// An "Unknown" answer (verdict holds what the scan returned for it): reused
	// until this time, then the file is asked about again. Zero for a decided
	// verdict, which is kept for as long as the file is unchanged.
	std::chrono::steady_clock::time_point unknownUntil{};
	// Timestamp of the last GetFileAttributesExW identity check, so hot paths
	// avoid hammering disk stat on every event for unchanged active binaries.
	std::chrono::steady_clock::time_point lastStatCheck{};
};

static bool isDeferredCacheEntry(const CachedFileVerdict& entry)
{
	return entry.unknownUntil != std::chrono::steady_clock::time_point{} &&
		(entry.detail.sViruskov == "Deferred" || entry.detail.sViruskov == "Error");
}

static std::mutex s_mtxVerdictCache;
static std::unordered_map<std::string, CachedFileVerdict> s_verdictCache;
static constexpr size_t kMaxVerdictCacheSize = 8192;
// The same answers by content SHA-256 (size/mtime unused), so a copy of a file
// under another path is not scanned again. Guarded by s_mtxVerdictCache.
static std::unordered_map<std::string, CachedFileVerdict> s_verdictBySha256;

// Caller holds s_mtxVerdictCache.
static void rememberVerdictBySha256(const std::string& sSha256, const CachedFileVerdict& entry)
{
	if (sSha256.empty())
		return;
	if (s_verdictBySha256.size() >= kMaxVerdictCacheSize)
	{
		auto it = s_verdictBySha256.begin();
		for (size_t i = 0; i < kMaxVerdictCacheSize / 2 && it != s_verdictBySha256.end(); ++i)
			it = s_verdictBySha256.erase(it);
	}
	s_verdictBySha256[sSha256] = entry;
}

static bool getFileIdentityUtf8(const std::string& sUtf8Path, uint64_t& nSizeOut, uint64_t& nMtimeOut)
{
	if (sUtf8Path.empty()) return false;
	int nWide = ::MultiByteToWideChar(CP_UTF8, 0, sUtf8Path.c_str(), -1, nullptr, 0);
	if (nWide <= 1) return false;
	std::wstring ws(static_cast<size_t>(nWide), L'\0');
	if (::MultiByteToWideChar(CP_UTF8, 0, sUtf8Path.c_str(), -1, &ws[0], nWide) <= 0) return false;
	ws.resize(static_cast<size_t>(nWide - 1));

	WIN32_FILE_ATTRIBUTE_DATA fad = {};
	if (!::GetFileAttributesExW(ws.c_str(), GetFileExInfoStandard, &fad)) return false;
	ULARGE_INTEGER sz;
	sz.LowPart = fad.nFileSizeLow;
	sz.HighPart = fad.nFileSizeHigh;
	nSizeOut = sz.QuadPart;
	ULARGE_INTEGER mt;
	mt.LowPart = fad.ftLastWriteTime.dwLowDateTime;
	mt.HighPart = fad.ftLastWriteTime.dwHighDateTime;
	nMtimeOut = mt.QuadPart;
	return true;
}

static int getCachedFileVerdictWithName(const std::string& sUtf8Path, std::string& sNameOut,
	DetectionNotifier::CloudScanDetail* pDetailOut = nullptr)
{
	sNameOut.clear();
	if (sUtf8Path.empty()) return 0;
	std::string lowerPath = sUtf8Path;
	for (auto& c : lowerPath) c = (char)::tolower((unsigned char)c);

	const auto now = std::chrono::steady_clock::now();
	{
		std::lock_guard<std::mutex> lock(s_mtxVerdictCache);
		auto it = s_verdictCache.find(lowerPath);
		if (it == s_verdictCache.end())
			return 0;
		// A cached "Unknown" / "Deferred" entry decides nothing for trust/quick queries.
		if (it->second.unknownUntil != std::chrono::steady_clock::time_point{})
			return 0;
		if (now - it->second.lastStatCheck < std::chrono::seconds(3))
		{
			sNameOut = it->second.threatName;
			if (pDetailOut)
			{
				*pDetailOut = it->second.detail;
				pDetailOut->fFromCache = true;
			}
			return it->second.verdict;
		}
	}

	uint64_t size = 0, mtime = 0;
	if (!getFileIdentityUtf8(sUtf8Path, size, mtime))
		return 0;

	std::lock_guard<std::mutex> lock(s_mtxVerdictCache);
	auto it = s_verdictCache.find(lowerPath);
	if (it != s_verdictCache.end() && it->second.size == size && it->second.mtime == mtime)
	{
		if (it->second.unknownUntil != std::chrono::steady_clock::time_point{})
			return 0;
		it->second.lastStatCheck = std::chrono::steady_clock::now();
		sNameOut = it->second.threatName;
		if (pDetailOut)
		{
			*pDetailOut = it->second.detail;
			pDetailOut->fFromCache = true;
		}
		return it->second.verdict;
	}
	return 0;
}

int DetectionNotifier::getCachedFileVerdict(const std::string& sUtf8Path, CloudScanDetail* pDetailOut)
{
	std::string sUnused;
	return getCachedFileVerdictWithName(sUtf8Path, sUnused, pDetailOut);
}

//
// Signature-only trust check through the fileDataProvider (libsyswin
// SignDataProvider): the same verification get_fls_verdict's enrichSignInfo
// runs, so a file is verified once per content - the result sits in the file's
// context, keyed by its hash, and is dropped when the file is modified.
//
// This used to call openedr_cloud.dll's Authenticode export, a second,
// independent WinVerifyTrust of every module and image with its own cache,
// whose catalog path was allowed to fetch certificates over the network.
//
// Trusted = a valid Authenticode signature (embedded, catalog or UWP package),
// the same meaning the export had. Fails closed: if the provider cannot be
// reached or the file cannot be verified, the file is NOT trusted.
//
bool DetectionNotifier::isFileSignatureTrusted(const std::string& sUtf8Path, std::string* pSignerOut)
{
	if (pSignerOut)
		pSignerOut->clear();
	if (sUtf8Path.empty())
		return false;

	struct CachedSigTrust {
		bool trusted = false;
		std::string vendor;
		uint64_t size = 0;
		uint64_t mtime = 0;
	};
	static std::mutex s_mtxSigCache;
	static std::unordered_map<std::string, CachedSigTrust> s_sigCache;
	static constexpr size_t kMaxSigCacheSize = 8192;

	std::string lowerPath = sUtf8Path;
	for (auto& c : lowerPath) c = (char)::tolower((unsigned char)c);

	uint64_t size = 0, mtime = 0;
	const bool hasIdentity = getFileIdentityUtf8(sUtf8Path, size, mtime);
	if (hasIdentity)
	{
		std::lock_guard<std::mutex> lock(s_mtxSigCache);
		auto it = s_sigCache.find(lowerPath);
		if (it != s_sigCache.end() && it->second.size == size && it->second.mtime == mtime)
		{
			if (pSignerOut)
				*pSignerOut = it->second.vendor;
			return it->second.trusted;
		}
	}

	try
	{
		const auto tSig0 = std::chrono::steady_clock::now();
		Variant vSign = execCommand(queryService("fileDataProvider"), "getSignInfo",
			Dictionary({ {"path", string::convertUtf8ToWChar(sUtf8Path)} }));
		const auto nSigMs = std::chrono::duration_cast<std::chrono::milliseconds>(
			std::chrono::steady_clock::now() - tSig0).count();
		if (nSigMs >= 500)
			LOGWRN(FMT("[SLOW-CALL] isFileSignatureTrusted took " << nSigMs << " ms on <" << sUtf8Path << ">"));
		std::string vendor;
		if (vSign.has("vendor"))
			vendor = string::convertWCharToUtf8(std::wstring(vSign["vendor"]));
		const bool trusted = static_cast<int64_t>(vSign.get("status", sys::win::SignStatus::Undefined)) ==
			static_cast<int64_t>(sys::win::SignStatus::Valid);
		if (hasIdentity)
		{
			std::lock_guard<std::mutex> lock(s_mtxSigCache);
			if (s_sigCache.size() >= kMaxSigCacheSize)
			{
				auto it = s_sigCache.begin();
				for (size_t i = 0; i < kMaxSigCacheSize / 2 && it != s_sigCache.end(); ++i)
					it = s_sigCache.erase(it);
			}
			s_sigCache[lowerPath] = CachedSigTrust{ trusted, vendor, size, mtime };
		}
		if (pSignerOut)
			*pSignerOut = std::move(vendor);
		return trusted;
	}
	catch (...)
	{
		return false;
	}
}

int DetectionNotifier::scanBufferWithLocalEngines(const std::string& sData, const std::string& sVirtualName, std::string& sThreatNameOut)
{
	sThreatNameOut.clear();
	if (sData.empty())
		return 0;
	try
	{
		InitOpenedrStatic();
		if (!s_openedr.ready.load() || !s_openedr.fnScanBytes)
			return 0;
		const std::string sName = sVirtualName.empty() ? std::string("buffer.txt") : sVirtualName;
		char* json = s_openedr.fnScanBytes(reinterpret_cast<const uint8_t*>(sData.data()), sData.size(), sName.c_str());
		if (!json)
			return 0;
		std::string report(json);
		s_openedr.fnFreeString(json);
		std::string verdict;
		if (!OpenedrReportVerdict(report, verdict))
			return 0;
		if (verdict == "Malicious" || verdict == "Suspicious")
		{
			std::string name;
			if (OpenedrReportFirstDetection(report, name) && !name.empty())
			{
				if (name.size() > 512)
					name.resize(512);
				sThreatNameOut = name;
			}
			openedr_static::WriteLog("buffer-scan-result", "name=" + sName + "; verdict=" + verdict +
				"; detection=" + sThreatNameOut);
			return verdict == "Malicious" ? 2 : 3;
		}
		return verdict == "Clean" ? 1 : 0;
	}
	catch (...)
	{
		return 0;
	}
}

int DetectionNotifier::scanFileWithLocalEngines(const std::string& sUtf8Path, std::string& sThreatNameOut)
{
	return scanFileWithLocalEngines(sUtf8Path, sThreatNameOut, nullptr, false);
}

int DetectionNotifier::scanFileWithStaticEngine(const std::string& sUtf8Path, std::string* pThreatNameOut)
{
	std::string threat;
	const int verdict = staticScanVerdictName(sUtf8Path, threat);
	if (pThreatNameOut)
		*pThreatNameOut = std::move(threat);
	return verdict;
}

static const char* FlsVerdictName(int nCv)
{
	switch (nCv)
	{
	case 0: return "Absent";
	case 1: return "Safe";
	case 2: return "Malicious";
	case 3: return "Unknown";
	case 4: return "Fail";
	default: return "Other";
	}
}

namespace {
	struct FlsResult
	{
		std::mutex mtx;
		std::condition_variable cv;
		bool done = false;
		bool ok = false;
		int nCv = -1;
		uint64_t elapsedUs = 0;
	};

	// Offloads Comodo FLS UDP queries so VirusKov Cloud runs concurrently on the calling thread.
	namespace FlsAsyncPool {
		constexpr int c_nWorkers = 4;

		struct Task
		{
			ObjPtr<cmd::cloud::fls::IFlsClient> pFls;
			std::string sHash;
			std::shared_ptr<FlsResult> res;
		};

		struct State
		{
			std::mutex mtx;
			std::condition_variable cv;
			std::deque<Task> queue;
			bool fStarted = false;
		};

		// Never destroyed: workers are detached and may still be running at process exit.
		static State& state()
		{
			static State* s_p = new State();
			return *s_p;
		}

		static void worker()
		{
			auto& st = state();
			for (;;)
			{
				Task task;
				{
					std::unique_lock<std::mutex> lock(st.mtx);
					st.cv.wait(lock, [&st] { return !st.queue.empty(); });
					task = std::move(st.queue.front());
					st.queue.pop_front();
				}

				int nCv = -1;
				bool ok = false;
				const auto t0 = std::chrono::steady_clock::now();
				try
				{
					if (task.pFls)
					{
						nCv = static_cast<int>(task.pFls->getFileVerdict(task.sHash));
						ok = true;
					}
				}
				catch (...) {}
				const uint64_t elapsedUs = static_cast<uint64_t>(
					std::chrono::duration_cast<std::chrono::microseconds>(
						std::chrono::steady_clock::now() - t0).count());

				{
					std::lock_guard<std::mutex> lk(task.res->mtx);
					task.res->nCv = nCv;
					task.res->elapsedUs = elapsedUs;
					task.res->ok = ok;
					task.res->done = true;
				}
				task.res->cv.notify_all();
			}
		}

		static std::shared_ptr<FlsResult> submit(ObjPtr<cmd::cloud::fls::IFlsClient> pFls, const std::string& sHash)
		{
			auto res = std::make_shared<FlsResult>();
			auto& st = state();
			{
				std::lock_guard<std::mutex> lock(st.mtx);
				if (!st.fStarted)
				{
					st.fStarted = true;
					for (int i = 0; i < c_nWorkers; ++i)
						std::thread(worker).detach();
				}
				st.queue.push_back(Task{ std::move(pFls), sHash, res });
			}
			st.cv.notify_one();
			return res;
		}
	} // namespace FlsAsyncPool
} // namespace

// staticScanVerdictName's codes (the shipped engine answers from VirusKov).
static const char* ViruskovVerdictName(int nVerdict)
{
	switch (nVerdict)
	{
	case 0: return "Deferred";
	case 1: return "Clean";
	case 2: return "Malicious";
	case 3: return "Suspicious";
	case 4: return "Unknown";
	default: return "Error";
	}
}

// Scans running now, by lowercased path and by content SHA-256. Two threads
// asking about the same file at the same time (the enricher and the async
// rescan queue, or two rescan workers) each hashed and scanned it in full -
// 70 s twice for one sample on a 2-core VM - and the same sample under another
// path (Temp drop + Desktop copy) was scanned again from scratch. A second
// caller now waits for the first and then reads its answer from the cache;
// when the answer was not cacheable it scans after the first, not alongside it.
namespace {
	struct InFlightScan
	{
		std::mutex mtx;
		std::condition_variable cv;
		bool fDone = false;
	};
	using InFlightScanMap = std::unordered_map<std::string, std::shared_ptr<InFlightScan>>;
	std::mutex s_mtxInFlightScans;
	InFlightScanMap s_inFlightByPath;
	InFlightScanMap s_inFlightBySha256;

	// Holds one key of an InFlightScanMap: acquire() waits while another
	// thread holds it, then holds it. Released (and waiters woken) when the
	// slot goes out of scope, a throwing scan included.
	class ScanSlot
	{
		InFlightScanMap* m_pMap = nullptr;
		std::string m_sKey;
		std::shared_ptr<InFlightScan> m_pScan;
	public:
		ScanSlot() = default;
		ScanSlot(const ScanSlot&) = delete;
		ScanSlot& operator=(const ScanSlot&) = delete;

		void acquire(InFlightScanMap& map, const std::string& sKey)
		{
			release();
			while (true)
			{
				std::shared_ptr<InFlightScan> pOther;
				{
					std::lock_guard<std::mutex> lock(s_mtxInFlightScans);
					auto& slot = map[sKey];
					if (!slot)
					{
						slot = std::make_shared<InFlightScan>();
						m_pMap = &map;
						m_sKey = sKey;
						m_pScan = slot;
						return;
					}
					pOther = slot;
				}
				std::unique_lock<std::mutex> lk(pOther->mtx);
				pOther->cv.wait(lk, [&pOther]() { return pOther->fDone; });
			}
		}

		void release()
		{
			if (!m_pScan)
				return;
			{
				std::lock_guard<std::mutex> lock(s_mtxInFlightScans);
				auto it = m_pMap->find(m_sKey);
				if (it != m_pMap->end() && it->second == m_pScan)
					m_pMap->erase(it);
			}
			{
				std::lock_guard<std::mutex> lk(m_pScan->mtx);
				m_pScan->fDone = true;
			}
			m_pScan->cv.notify_all();
			m_pScan.reset();
		}

		~ScanSlot() { release(); }
	};
}

int DetectionNotifier::scanFileWithLocalEngines(const std::string& sUtf8Path, std::string& sThreatNameOut,
	CloudScanDetail* pDetail, bool fBypassDeferredCache)
{
	if (sUtf8Path.empty())
		return 0;

	std::string lowerPath = sUtf8Path;
	for (auto& c : lowerPath) c = (char)::tolower((unsigned char)c);

	// After waiting, scanFileWithLocalEnginesOnce finds the first caller's
	// answer in s_verdictCache, or scans if it was not cacheable.
	ScanSlot pathSlot;
	pathSlot.acquire(s_inFlightByPath, lowerPath);
	return scanFileWithLocalEnginesOnce(sUtf8Path, sThreatNameOut, pDetail, fBypassDeferredCache);
}

int DetectionNotifier::scanFileWithLocalEnginesOnce(const std::string& sUtf8Path, std::string& sThreatNameOut,
	CloudScanDetail* pDetail, bool fBypassDeferredCache)
{
	CloudScanDetail detail;
	if (sUtf8Path.empty())
		return 0;

	std::string lowerPath = sUtf8Path;
	for (auto& c : lowerPath) c = (char)::tolower((unsigned char)c);

	uint64_t size = 0, mtime = 0;
	bool hasIdentity = getFileIdentityUtf8(sUtf8Path, size, mtime);

	if (hasIdentity)
	{
		std::lock_guard<std::mutex> lock(s_mtxVerdictCache);
		auto it = s_verdictCache.find(lowerPath);
		const bool fUnknownExpired = it != s_verdictCache.end() &&
			it->second.unknownUntil != std::chrono::steady_clock::time_point{} &&
			std::chrono::steady_clock::now() >= it->second.unknownUntil;
		const bool fBypass = fBypassDeferredCache && it != s_verdictCache.end() && isDeferredCacheEntry(it->second);
		if (it != s_verdictCache.end() && it->second.size == size && it->second.mtime == mtime && !fUnknownExpired && !fBypass)
		{
			sThreatNameOut = it->second.threatName;
			if (pDetail)
			{
				*pDetail = it->second.detail;
				pDetail->fFromCache = true;
			}
			return it->second.verdict;
		}
	}

	int verdict = 0;
	bool cloudEnabled = s_enableCloud.load(std::memory_order_relaxed);
	bool preferCloud = s_cloudFirst.load(std::memory_order_relaxed);
	int cleanCode = s_cleanVerdict.load(std::memory_order_relaxed);
	int malCode = s_malwareVerdict.load(std::memory_order_relaxed);

	// Held until this scan's answer is in the caches below.
	ScanSlot sha256Slot;
	t_nLastCloudSha256Ms = 0;
	const auto tScanTotal0 = std::chrono::steady_clock::now();
	if (!cloudEnabled)
	{
		// Offline mode: openedr_static runs without cloud and without trusting cloud scores
		const auto t0 = std::chrono::steady_clock::now();
		verdict = staticScanVerdictName(sUtf8Path, sThreatNameOut);
		detail.nStaticUs += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
			std::chrono::steady_clock::now() - t0).count());
		detail.sViruskov = ViruskovVerdictName(verdict);
		if (verdict == 2 || verdict == 3)
			detail.sViruskovName = sThreatNameOut;
	}
	else if (preferCloud)
	{
		// 1. Hash once (SHA-1 for Comodo FLS, SHA-256 + byte size for cache and openedr_cloud)
		const auto tHash0 = std::chrono::steady_clock::now();
		std::string sHash, sSha256;
		uint64_t nHashedBytes = 0;
		const bool fHashed = sha1AndSha256HexOfFileUtf8(sUtf8Path, sHash, sSha256,
			&detail.nHashReadUs, &detail.nSha1HashUs, &detail.nSha256HashUs, &nHashedBytes);
		detail.nSha1Us += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
			std::chrono::steady_clock::now() - tHash0).count());
		detail.sSha1 = sHash;
		detail.sSha256 = sSha256;

		// Same content under another path: wait for a scan of it that is
		// running, then reuse its answer instead of asking FLS and running the
		// engines again. Keyed on SHA-256, never SHA-1 (colliding SHA-1 pairs
		// can be made, so a clean twin could whitelist a malicious one).
		bool fContentHit = false;
		if (!sSha256.empty())
		{
			sha256Slot.acquire(s_inFlightBySha256, sSha256);
			std::lock_guard<std::mutex> lock(s_mtxVerdictCache);
			auto it = s_verdictBySha256.find(sSha256);
			if (it != s_verdictBySha256.end())
			{
				const bool fUnknownExpired = it->second.unknownUntil != std::chrono::steady_clock::time_point{} &&
					std::chrono::steady_clock::now() >= it->second.unknownUntil;
				const bool fBypass = fBypassDeferredCache && isDeferredCacheEntry(it->second);
				if (!fUnknownExpired && !fBypass)
				{
					const CloudScanDetail hashTimes = detail;
					detail = it->second.detail;
					detail.nSha1Us = hashTimes.nSha1Us;
					detail.nHashReadUs = hashTimes.nHashReadUs;
					detail.nSha1HashUs = hashTimes.nSha1HashUs;
					detail.nSha256HashUs = hashTimes.nSha256HashUs;
					detail.nCloudSha256Ms = 0;
					detail.nFlsUs = 0;
					detail.nStaticUs = 0;
					detail.fFromCache = true;
					verdict = it->second.verdict;
					sThreatNameOut = it->second.threatName;
					fContentHit = true;
				}
			}
		}

		if (!fContentHit)
		{
			auto applyFlsVerdict = [&](int nCv)
			{
				detail.sFls = FlsVerdictName(nCv);
				detail.nFlsVerdict = nCv;
				if (nCv == cleanCode)
				{
					verdict = cleanCode;
					sThreatNameOut = "Cloud.FLS.Clean";
				}
				else if (nCv == malCode)
				{
					verdict = malCode;
					sThreatNameOut = "Cloud.FLS.Malware";
				}
			};
			auto applyViruskovVerdict = [&](int vVk, const std::string& sVkThreat, uint64_t nVkUs)
			{
				detail.nStaticUs += nVkUs;
				detail.sViruskov = ViruskovVerdictName(vVk);
				if (vVk == 2 || vVk == 3)
				{
					verdict = vVk;
					sThreatNameOut = sVkThreat;
					detail.sViruskovName = sVkThreat;
				}
				else if (vVk == cleanCode && verdict == 0)
				{
					verdict = cleanCode;
					sThreatNameOut = sVkThreat.empty() ? "Static.Clean" : sVkThreat;
				}
				else if (verdict == 0)
				{
					verdict = vVk;
				}
			};

			ObjPtr<cmd::cloud::fls::IFlsClient> pFls;
			if (!sHash.empty())
			{
				try
				{
					pFls = queryInterface<cmd::cloud::fls::IFlsClient>(queryService("flsService"));
				}
				catch (...) {}
			}

			bool fFlsReady = false;
			if (pFls)
			{
				try { fFlsReady = pFls->isFileVerdictReady(sHash); } catch (...) {}
			}

			if (pFls && fFlsReady)
			{
				try
				{
					const auto tFls0 = std::chrono::steady_clock::now();
					auto cv = pFls->getFileVerdict(sHash);
					detail.nFlsUs += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
						std::chrono::steady_clock::now() - tFls0).count());
					applyFlsVerdict(static_cast<int>(cv));
				}
				catch (...) {}

				if (verdict != malCode)
				{
					const auto tStat0 = std::chrono::steady_clock::now();
					std::string sVkThreat;
					const int vVk = staticScanVerdictName(sUtf8Path, sVkThreat, sSha256, nHashedBytes, fHashed);
					const uint64_t nVkUs = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
						std::chrono::steady_clock::now() - tStat0).count());
					applyViruskovVerdict(vVk, sVkThreat, nVkUs);
				}
			}
			else
			{
				// FLS misses network cache: dispatch FLS onto FlsAsyncPool and query VirusKov concurrently.
				std::shared_ptr<FlsResult> pFlsRes;
				if (pFls)
					pFlsRes = FlsAsyncPool::submit(pFls, sHash);

				const auto tStat0 = std::chrono::steady_clock::now();
				std::string sVkThreat;
				const int vVk = staticScanVerdictName(sUtf8Path, sVkThreat, sSha256, nHashedBytes, fHashed);
				const uint64_t nVkUs = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
					std::chrono::steady_clock::now() - tStat0).count());

				if (vVk == 2 || vVk == 3)
				{
					// Already convicted: capture FLS metadata only if already finished without stalling remediation.
					if (pFlsRes)
					{
						std::lock_guard<std::mutex> lk(pFlsRes->mtx);
						if (pFlsRes->done && pFlsRes->ok)
						{
							detail.nFlsUs += pFlsRes->elapsedUs;
							detail.sFls = FlsVerdictName(pFlsRes->nCv);
							detail.nFlsVerdict = pFlsRes->nCv;
						}
					}
					applyViruskovVerdict(vVk, sVkThreat, nVkUs);
				}
				else
				{
					if (pFlsRes)
					{
						std::unique_lock<std::mutex> lk(pFlsRes->mtx);
						pFlsRes->cv.wait(lk, [&pFlsRes] { return pFlsRes->done; });
						if (pFlsRes->ok)
						{
							detail.nFlsUs += pFlsRes->elapsedUs;
							applyFlsVerdict(pFlsRes->nCv);
						}
					}
					applyViruskovVerdict(vVk, sVkThreat, nVkUs);
				}
			}
		}
	}
	else
	{
		// Local openedr_static / VirusKov Cloud scan first
		const auto tStat0 = std::chrono::steady_clock::now();
		verdict = staticScanVerdictName(sUtf8Path, sThreatNameOut);
		detail.nStaticUs += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
			std::chrono::steady_clock::now() - tStat0).count());
		detail.sViruskov = ViruskovVerdictName(verdict);
		if (verdict == 2 || verdict == 3)
			detail.sViruskovName = sThreatNameOut;

		// Also consult Comodo Cloud FLS unless VirusKov already convicted Malware/Suspicious
		if (verdict != 2 && verdict != 3)
		{
			const auto tHash0 = std::chrono::steady_clock::now();
			std::string sHash = sha1HexOfFileUtf8(sUtf8Path);
			detail.nSha1Us += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
				std::chrono::steady_clock::now() - tHash0).count());
			detail.sSha1 = sHash;
			if (!sHash.empty())
			{
				try
				{
					auto pFls = queryInterface<cmd::cloud::fls::IFlsClient>(queryService("flsService"));
					if (pFls)
					{
						const auto tFls0 = std::chrono::steady_clock::now();
						auto cv = pFls->getFileVerdict(sHash);
						detail.nFlsUs += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
							std::chrono::steady_clock::now() - tFls0).count());
						int nCv = static_cast<int>(cv);
						detail.sFls = FlsVerdictName(nCv);
						detail.nFlsVerdict = nCv;
						if (nCv == malCode)
						{
							verdict = malCode;
							sThreatNameOut = "Cloud.FLS.Malware";
						}
						else if (nCv == cleanCode && (verdict == 0 || isUnknownVerdict(verdict)))
						{
							verdict = cleanCode;
							sThreatNameOut = "Cloud.FLS.Clean";
						}
					}
				}
				catch (...) {}
			}
		}
	}
	detail.nCloudSha256Ms = t_nLastCloudSha256Ms;
	const auto nScanTotalMs = std::chrono::duration_cast<std::chrono::milliseconds>(
		std::chrono::steady_clock::now() - tScanTotal0).count();
	if (nScanTotalMs >= 500)
		LOGWRN(FMT("[SLOW-CALL] scanFileWithLocalEngines took " << nScanTotalMs << " ms on <" << sUtf8Path
			<< "> | hash=" << (detail.nSha1Us / 1000) << "ms (read=" << (detail.nHashReadUs / 1000)
			<< "ms sha1=" << (detail.nSha1HashUs / 1000) << "ms sha256=" << (detail.nSha256HashUs / 1000)
			<< "ms) fls=" << (detail.nFlsUs / 1000)
			<< "ms static=" << (detail.nStaticUs / 1000) << "ms (cloud.sha256=" << detail.nCloudSha256Ms << "ms)"
			<< (detail.fFromCache ? " [content cache]" : "")));

	// 3 here is staticScanVerdictName's "Suspicious" (the FLS steps above only
	// ever store the clean / malware codes). The cfg's unknownVerdicts list
	// [0, 3, 4] means 3 = "unknown reputation" for event fields, and applying it
	// here turned every cloud "Suspicious" answer into Unknown: the callers'
	// r == 3 handling (alert, record, block list) never ran.
	constexpr int c_nStaticSuspicious = 3;
	if (pDetail)
		*pDetail = detail;
	if (verdict != c_nStaticSuspicious && isUnknownVerdict(verdict))
	{
		sThreatNameOut.clear();
		const int nUnknown = s_unknownVerdictDefault.load(std::memory_order_relaxed);
		// VirusKov answered "Unknown" -> reuse for unknownAnswerCacheSeconds;
		// "Deferred" / "Error" -> cool down for 60 s so stalled files don't loop.
		// Comodo FLS answered "Absent" / "Unknown" -> reuse for flsAnswerCacheSeconds.
		const int nViruskovTtl = (detail.sViruskov == "Unknown")
			? s_unknownAnswerCacheSeconds.load(std::memory_order_relaxed)
			: ((detail.sViruskov == "Deferred" || detail.sViruskov == "Error") ? 60 : 0);
		const int nFlsTtl = (detail.sFls == "Absent" || detail.sFls == "Unknown")
			? s_flsAnswerCacheSeconds.load(std::memory_order_relaxed)
			: 0;
		const int nTtl = (nViruskovTtl > 0) ? nViruskovTtl : nFlsTtl;
		if (hasIdentity && nTtl > 0)
		{
			std::lock_guard<std::mutex> lock(s_mtxVerdictCache);
			if (s_verdictCache.size() >= kMaxVerdictCacheSize)
			{
				auto it = s_verdictCache.begin();
				for (size_t i = 0; i < kMaxVerdictCacheSize / 2 && it != s_verdictCache.end(); ++i)
					it = s_verdictCache.erase(it);
			}
			const auto now = std::chrono::steady_clock::now();
			CachedFileVerdict entry{ nUnknown, std::string(), size, mtime, detail,
				now + std::chrono::seconds(nTtl), now };
			if (!detail.fFromCache && detail.sViruskov != "Deferred" && detail.sViruskov != "Error") // never poison SHA-256 cache with transient timeouts
				rememberVerdictBySha256(detail.sSha256, entry);
			s_verdictCache[lowerPath] = std::move(entry);
		}
		return nUnknown;
	}

	const bool fFlsCleanWithDeferredViruskov =
		(verdict == cleanCode && detail.sFls == "Safe" &&
		 (detail.sViruskov == "Deferred" || detail.sViruskov == "Error"));
	if (hasIdentity && verdict > 0 &&
		(fFlsCleanWithDeferredViruskov || (detail.sViruskov != "Deferred" && detail.sViruskov != "Error")))
	{
		std::lock_guard<std::mutex> lock(s_mtxVerdictCache);
		if (s_verdictCache.size() >= kMaxVerdictCacheSize)
		{
			// Half of it. (Without ++i this emptied the whole cache, and every
			// file was hashed and asked about again.)
			auto it = s_verdictCache.begin();
			for (size_t i = 0; i < kMaxVerdictCacheSize / 2 && it != s_verdictCache.end(); ++i)
			{
				it = s_verdictCache.erase(it);
			}
		}
		CloudScanDetail cacheDetail = detail;
		if (fFlsCleanWithDeferredViruskov)
			cacheDetail.sViruskov = "Unknown";
		const auto now = std::chrono::steady_clock::now();
		CachedFileVerdict entry{ verdict, sThreatNameOut, size, mtime, std::move(cacheDetail), {}, now };
		if (!detail.fFromCache)
			rememberVerdictBySha256(entry.detail.sSha256, entry);
		s_verdictCache[lowerPath] = std::move(entry);
	}

	return verdict;
}

bool DetectionNotifier::isProtectionPaused()
{
	return s_fProtectionPaused.load(std::memory_order_relaxed);
}

Variant DetectionNotifier::execute(Variant vCommand, Variant vParams){
	TRACE_BEGIN;
	using variant::getByPathSafe;
	LOGLVL(Debug, "Process command <" << vCommand << ">");
	if (!vParams.isEmpty())
		LOGLVL(Trace, "Command parameters:\n" << vParams);

	if (vCommand == "put")
	{
		if (!vParams.has("data"))
			error::InvalidArgument(SL, "Missing field <data> in parameters").throwException();

		Variant vEvent = vParams["data"];
		if (!isDetectionEvent(vEvent))
			return {};

		if (s_fProtectionPaused.load())
		{
			LOGLVL(Detailed, "detnotif: Protection is PAUSED. Suppressing all alerts, notifications and storage.");
			return {};
		}

		// PUM registry candidate (PUM_REGISTRY_CANDIDATE in ptm.local.src):
		// the policy only narrowed the key path and writer trust; ask the
		// cloud whether this specific value name/data is actually a PUM
		// before anything else runs. Not PUM (or cloud unreachable) -> drop
		// the event here, never falling through to kill/quarantine/revert.
		{
			std::string sEventTypeForPum = vEvent.get("eventType", std::string());
			if (sEventTypeForPum.empty())
				sEventTypeForPum = vEvent.get("type", std::string());
			if (sEventTypeForPum == "MLE_PUM_REGISTRY_CANDIDATE")
			{
				std::string sKeyPath = vEvent.get("pumKeyPath", std::string());
				std::string sValueName = vEvent.get("pumValueName", std::string());
				std::string sValueData = vEvent.get("pumValueData", std::string());
				std::string sThreatName;
				if (!queryCloudPumVerdict(sKeyPath, sValueName, sValueData, sThreatName))
					return {}; // Cloud said no, or was unreachable: fail closed, no action.

				// Confirmed PUM: promote into a normal detection and fall
				// through to the existing kill/quarantine/notification flow.
				vEvent.put("threatName", sThreatName);
				vEvent.put("threatType", std::string("PUM"));
				vEvent.put("verdict", int64_t(2));
				vEvent.put("registryRevert", true);
				vEvent.put("should_trust_viruskov_cloud", true);
				vEvent.put("should_trust_comodo_fls_cloud", true);
			}
		}

		// Hosts File Self-Defense & Behavioral Protection:
		// Always sanitize Hosts file so active non-comment entries are deleted!
		(void)sanitizeHostsFile();

		// Provide X mark critical severity flag in any detection (that is not a HIPS alert)
		// as requested by the user, so the GUI can parse it as a critical threat.
		vEvent.put("severity", int64_t(3)); // 3 maps to asCritical (X mark)
		vEvent.put("alert_kind", "critical");

		// Auto-generate a human-readable <title> so GUI consumers always have
		// one; neither policy createEvent data nor the FLS verdict path sets
		// it themselves (root cause of "no title" toasts).
		if (!vEvent.has("title") || std::string(vEvent["title"]).empty())
		{
			std::string sTitle = vEvent.get("type", std::string());
			if (sTitle.empty())
				sTitle = vEvent.get("eventType", std::string());
			if (sTitle.empty())
			{
				auto optBaseType = getByPathSafe(vEvent, "baseType");
				if (optBaseType.has_value())
					sTitle = std::string(optBaseType.value());
			}

			auto extractValidPath = [&](const std::string_view& pathKey) -> std::string {
				if (auto optP = getByPathSafe(vEvent, pathKey)) {
					std::string str = std::string(optP.value());
					if (!str.empty() && str != "<undefined>" && str != "null")
						return str;
				}
				return {};
			};

			// Returns the first non-empty valid path among the given keys.
			auto tryPaths = [&](std::initializer_list<const char*> keys) -> std::string {
				for (const char* k : keys)
				{
					std::string v = extractValidPath(k);
					if (!v.empty())
						return v;
				}
				return {};
			};

			auto extractId = [&](const std::string_view& pathKey) -> uint64_t {
				if (auto opt = getByPathSafe(vEvent, pathKey)) {
					try {
						if (opt.value().getType() == variant::ValueType::Integer)
							return static_cast<uint64_t>(opt.value());
						else if (opt.value().getType() == variant::ValueType::String) {
							std::string s = std::string(opt.value());
							if (!s.empty() && s != "<undefined>" && s != "null")
								return std::stoull(s);
						}
						else {
							return static_cast<uint64_t>(opt.value());
						}
					} catch (...) {}
				}
				return 0;
			};

			uint64_t nGid = extractId("childProcess.id");
			if (nGid == 0) nGid = extractId("childProcess.pid");
			if (nGid == 0 && vEvent.has("processes"))
			{
				try {
					auto vSeq = vEvent.get("processes");
					if (vSeq.getType() == variant::ValueType::Sequence && vSeq.getSize() > 0)
					{
						auto vLeaf = vSeq[vSeq.getSize() - 1];
						if (vLeaf.has("id"))
							nGid = static_cast<uint64_t>(vLeaf["id"]);
						else if (vLeaf.has("pid"))
							nGid = static_cast<uint64_t>(vLeaf["pid"]);
					}
				} catch (...) {}
			}
			if (nGid == 0)
			{
				int64_t nFileVerdict = 0;
				if (auto optVerdictF = getByPathSafe(vEvent, "file.verdict"))
					try { nFileVerdict = std::stoll(std::string(optVerdictF.value())); } catch (...) {}

				if (nFileVerdict != 2)
				{
					nGid = extractId("process.id");
					if (nGid == 0) nGid = extractId("process.pid");
				}
			}

			// Determine initial action based on verdict
			int64_t nVerdict = 0;
			if (auto optVerdict = getByPathSafe(vEvent, "childProcess.verdict"))
			{
				try { nVerdict = std::stoll(std::string(optVerdict.value())); } catch (...) {}
			}
			else if (auto optVerdictP = getByPathSafe(vEvent, "process.imageFile.verdict"))
			{
				try { nVerdict = std::stoll(std::string(optVerdictP.value())); } catch (...) {}
			}
			else if (auto optVerdictF = getByPathSafe(vEvent, "file.verdict"))
			{
				try { nVerdict = std::stoll(std::string(optVerdictF.value())); } catch (...) {}
			}
			else if (vEvent.has("processes"))
			{
				try
				{
					auto vSeq = vEvent.get("processes");
					if (vSeq.getType() == variant::ValueType::Sequence && vSeq.getSize() > 0)
					{
						auto lastProc = vSeq[vSeq.getSize() - 1];
						if (lastProc.has("verdict"))
						{
							nVerdict = static_cast<int64_t>(lastProc["verdict"]);
						}
					}
				}
				catch (...) {}
			}

			int64_t nRootMalwarePid = 0;
			int64_t nRootMalwareVerdict = 0;
			std::string sRootMalwarePath;
			std::string sRootMalwareHash;
			std::string sPath = extractValidPath("quarantineTarget");

			// Check if this process or threat was already quarantined, lock sPath to the original threat
			if (sPath.empty())
			{
				std::scoped_lock _lock(s_mtxQuarantineLock);
				if (nGid != 0)
				{
					auto it = s_quarantinedPids.find(nGid);
					if (it != s_quarantinedPids.end())
						sPath = it->second;
				}
				if (sPath.empty())
				{
					uint64_t procPid = extractId("process.pid");
					if (procPid != 0)
					{
						auto it = s_quarantinedPids.find(procPid);
						if (it != s_quarantinedPids.end())
							sPath = it->second;
					}
				}
			}

			// If quarantineTarget is not set, resolve based on detection type
			if (sPath.empty())
			{
				// 1. If childProcess exists (Process Creation Detection), target the child
				sPath = tryPaths({
					"childProcess.imageFile.rawPath",
					"childProcess.imageFile.path",
					"childProcess.imagePath",
					"childProcess.path",
					"childProcess.imageFile.abstractPath"
				});

				// 2. Deep Process Ancestry Trace (Root Cause & Initial Dropper Discovery)
				//    Walk the processes chain backwards (from leaf to root) to identify:
				//    a) Any explicit malware ancestor process (verdict == 2 ONLY, or known malware).
				//       NOTE: verdict 3 == FileVerdict::Unknown (clean/temiz dosya da 3 verir).
				//       Unknown must NEVER be treated as malware, otherwise every
				//       Explorer copy (flsVerdict 3) becomes "root malware".
				//    b) If the leaf was a LOLBIN/system proxy (e.g. msiexec, wscript, powershell, cmd), find the non-system user binary that launched it!
				if (sPath.empty() && vEvent.has("processes"))
				{
					try
					{
						auto vSeq = vEvent.get("processes");
						if (vSeq.getType() == variant::ValueType::Sequence && vSeq.getSize() > 0)
						{
							std::string sLeafPath;
							int64_t nLeafVerdict = 0;

							for (int i = static_cast<int>(vSeq.getSize()) - 1; i >= 0; --i)
							{
								auto vProc = vSeq[i];
								int64_t vVal = 0;
								if (vProc.has("verdict")) {
									try { vVal = static_cast<int64_t>(vProc["verdict"]); } catch (...) {}
								}

								std::string pPath;
								for (const char* field : {"imageFile.rawPath", "imageFile.path", "imagePath", "path", "imageFile.abstractPath"}) {
									if (auto optP = variant::getByPathSafe(vProc, field)) {
										std::string s = std::string(optP.value());
										if (!s.empty() && s != "<undefined>" && s != "null") {
											pPath = s;
											break;
										}
									}
								}

								std::string pHash;
								for (const char* hField : {"imageHash", "hash", "imageFile.imageHash"}) {
									if (auto optH = variant::getByPathSafe(vProc, hField)) {
										std::string h = std::string(optH.value());
										if (!h.empty() && h != "<undefined>" && h != "null") {
											pHash = h;
											break;
										}
									}
								}

								int64_t pPid = 0;
								if (vProc.has("pid")) {
									try { pPid = static_cast<int64_t>(vProc["pid"]); } catch (...) {}
								}

								if (i == static_cast<int>(vSeq.getSize()) - 1)
								{
									sLeafPath = pPath;
									nLeafVerdict = vVal;
								}

								// Check if this ancestor is explicit malware or known malware.
								// verdict 2 == MALWARE. verdict 3 == Unknown -> NOT malware.
								if (vVal == 2 || (!pPath.empty() && isKnownMalware(pPath, pHash)))
								{
									sRootMalwarePath = pPath;
									sRootMalwareHash = pHash;
									nRootMalwarePid = pPid;
									nRootMalwareVerdict = 2;
									break; // Found root malicious attacker!
								}

								// Check if ancestor is a user/temp/desktop binary launching a LOLBIN
								if (sRootMalwarePath.empty() && !pPath.empty())
								{
									std::string sLower = toLowerStr(pPath);
									if (sLower.find("\\users\\") != std::string::npos ||
										sLower.find("\\temp\\") != std::string::npos ||
										sLower.find("\\appdata\\") != std::string::npos)
									{
										if (sLower.find("explorer.exe") == std::string::npos &&
											sLower.find("svchost.exe") == std::string::npos &&
											sLower.find("winlogon.exe") == std::string::npos &&
											sLower.find("userinit.exe") == std::string::npos)
										{
											sRootMalwarePath = pPath;
											sRootMalwareHash = pHash;
											nRootMalwarePid = pPid;
											nRootMalwareVerdict = 3;
										}
									}
								}
							}

							if (!sRootMalwarePath.empty())
							{
								sPath = sRootMalwarePath;
								if (nVerdict == 0 || nVerdict == 1)
									nVerdict = nRootMalwareVerdict;
								LOGLVL(Critical, FMT("detnotif: Deep Trace identified ROOT MALICIOUS PAYLOAD <" 
									<< sRootMalwarePath << "> (pid=" << nRootMalwarePid << ", verdict=" << nRootMalwareVerdict << ")"));
							}
							else if (sPath.empty() && !sLeafPath.empty())
							{
								sPath = sLeafPath;
								if (nVerdict == 0)
									nVerdict = nLeafVerdict;
							}
						}
					}
					catch (...) {}
				}

				// 3. If it's a File Event or File Detection, resolve target file path
				if (sPath.empty())
				{
					sPath = tryPaths({
						"file.rawPath",
						"file.path",
						"file.abstractPath"
					});
				}

				// 4. Direct process behavioral detection - only if processes sequence was NOT a multi-process chain
				if (sPath.empty())
				{
					bool isMultiProcessChain = false;
					if (vEvent.has("processes"))
					{
						try {
							auto vSeq = vEvent.get("processes");
							if (vSeq.getType() == variant::ValueType::Sequence && vSeq.getSize() > 1)
								isMultiProcessChain = true;
						} catch (...) {}
					}
				if (!isMultiProcessChain)
				{
					sPath = tryPaths({
						"process.imageFile.rawPath",
						"process.imageFile.path",
						"process.imagePath",
						"process.path",
						"process.imageFile.abstractPath"
					});
				}
			}
		}

			// Check trust flags: should_trust_viruskov_cloud & should_trust_comodo_fls_cloud
			bool bShouldTrustViruskovCloud = true;
			if (auto optTrustVk = variant::getByPathSafe(vEvent, "should_trust_viruskov_cloud"))
			{
				try {
					auto vTrust = optTrustVk.value();
					if (vTrust.getType() == variant::ValueType::Boolean)
						bShouldTrustViruskovCloud = static_cast<bool>(vTrust);
				} catch (...) {}
			}
			else if (auto optTrustCompany = variant::getByPathSafe(vEvent, "should_trust_company_whitelist"))
			{
				try {
					auto vTrust = optTrustCompany.value();
					if (vTrust.getType() == variant::ValueType::Boolean)
						bShouldTrustViruskovCloud = static_cast<bool>(vTrust);
				} catch (...) {}
			}

			bool bShouldTrustFlsCloud = true;
			if (auto optTrustFls = variant::getByPathSafe(vEvent, "should_trust_comodo_fls_cloud"))
			{
				try {
					auto vTrust = optTrustFls.value();
					if (vTrust.getType() == variant::ValueType::Boolean)
						bShouldTrustFlsCloud = static_cast<bool>(vTrust);
				} catch (...) {}
			}

			std::string sScanThreatName;
			bool bFlsMalicious = false;
			bool bStaticConfirmedMalicious = false;

			if (!sPath.empty())
			{
				bool bIsTrustedByViruskovCloud = false;
				bool bIsMaliciousVendor = false;

				std::string sDosCheck = NtPathToDosPathString(sPath);
				const std::string& sPathForSig = sDosCheck.empty() ? sPath : sDosCheck;

				CloudScanDetail sigDetail;
				int nSigScan = getCachedFileVerdict(sPathForSig, &sigDetail);
				std::string sThreatTmp;
				if (nSigScan == 0)
				{
					nSigScan = scanFileWithLocalEngines(sPathForSig, sThreatTmp, &sigDetail);
				}
				std::string sStaticThreat;
				bStaticConfirmedMalicious = staticScanVerdictName(sPathForSig, sStaticThreat) == 2;
				if (bStaticConfirmedMalicious && sThreatTmp.empty())
					sThreatTmp = sStaticThreat;

				if (sigDetail.sFls == "Malicious" || sigDetail.nFlsVerdict == 2)
					bFlsMalicious = true;
				if (!sigDetail.sViruskovName.empty())
					sScanThreatName = sigDetail.sViruskovName;
				else if (!sThreatTmp.empty() && sThreatTmp != "Cloud.FLS.Clean" && sThreatTmp != "Static.Clean")
					sScanThreatName = sThreatTmp;
				else if (bFlsMalicious)
					sScanThreatName = "OpenEDR FLS Malicious Verdict";

				if (sigDetail.sViruskov == "Malicious" || sigDetail.sViruskov == "Suspicious" || nSigScan == 2 || nSigScan == 3)
				{
					bIsMaliciousVendor = true;
					nVerdict = 2; // Strict malware verdict
					LOGLVL(Critical, FMT("detnotif: VIRUSKOV CLOUD MALICIOUS/SUSPICIOUS VERDICT DETECTED for <" << sPath << ">. Strict enforcement active."));
				}
				else if (bShouldTrustViruskovCloud && sigDetail.sViruskov == "Clean")
				{
					bIsTrustedByViruskovCloud = true;
				}

				bool bIsTrustedByFlsCloud = (bShouldTrustFlsCloud && (nVerdict == 1 || sigDetail.sFls == "Safe") && !bIsMaliciousVendor);

				if (bIsTrustedByViruskovCloud || bIsTrustedByFlsCloud)
				{
					// Do not kill or quarantine the SAFE process! Look for an untrusted ancestor process instead.
					if (!sRootMalwarePath.empty())
					{
						LOGLVL(Critical, FMT("detnotif: Trust check ACTIVE (ViruskovCloud=" << bIsTrustedByViruskovCloud << ", FlsCloud=" << bIsTrustedByFlsCloud << "). Bypassing SAFE target <" 
							<< sPath << "> and redirecting quarantine to untrusted ancestor <" << sRootMalwarePath << ">"));
						sPath = sRootMalwarePath;
						nVerdict = nRootMalwareVerdict;
					}
					else
					{
						LOGLVL(Critical, FMT("detnotif: Trust check ACTIVE (ViruskovCloud=" << bIsTrustedByViruskovCloud << ", FlsCloud=" << bIsTrustedByFlsCloud << "). Suppressing alert, registry cleanup, quarantine/kill, and telemetry for SAFE process <" << sPath << ">"));
						return {};
					}
				}
				else if (bShouldTrustFlsCloud && nVerdict == 4)
				{
					LOGLVL(Critical, FMT("detnotif: FLS Verdict is FAIL/ERROR (4). Suppressing immediate kill/quarantine for <" << sPath << "> until FLS cloud recovers."));
					sPath.clear();
					nGid = 0;
				}
			}

			// EDR behavior/rule detections remain visible in telemetry, but they
			// cannot update driver verdicts or trigger remediation unless the
			// independent static scan confirms the file as malicious.
			if (nVerdict > 0 && !bStaticConfirmedMalicious)
				LOGLVL(Critical, FMT("detnotif: static-verdict gate held remediation for EDR detection <" << sPath << "> verdict=" << nVerdict));
			if (nGid > 0 && nVerdict > 0 && bStaticConfirmedMalicious)
			{
				HMODULE hOwly = getOwlyshieldModule();
				if (!hOwly) hOwly = getOwlyshieldModule();
				if (hOwly)
				{
					typedef int32_t (*UpdateVerdictFn)(uint32_t, uint8_t);
					auto fnUpdate = (UpdateVerdictFn)::GetProcAddress(hOwly, "owlyshield_update_process_verdict");
					if (fnUpdate)
						fnUpdate(static_cast<uint32_t>(nGid), static_cast<uint8_t>(nVerdict));
				}
			}

			// Update vEvent so quarantineTarget is explicitly populated in the event JSON dictionary
			if (!sPath.empty())
				vEvent.put("quarantineTarget", sPath);

			// Safety gate: never kill/quarantine a core Windows process. A
			// behavioral heuristic (e.g. MLE_PSW_STEALER firing on explorer.exe
			// reading a browser profile) must not terminate the user's shell or
			// a session/security process. The alert/telemetry still flows, only
			// the destructive reaction is suppressed.
			if (!sPath.empty() && isProtectedSystemProcessPath(sPath))
			{
				LOGLVL(Critical, FMT("detnotif: SKIPPING kill/quarantine for protected Windows system process <" << sPath << "> (detection=" << vEvent.get("type", std::string()) << ")"));
				sPath.clear();
				nGid = 0;
				nRootMalwarePid = 0;
			}

		if (!sPath.empty())
			sTitle += (sTitle.empty() ? "" : ": ") + sPath;

		// Surface the flagged registry key itself (virus/PUA persistence):
		// operators must see WHICH key, not just which process. Primary
		// source is the PTM "registryDeleteTarget" field, but MLE detections
		// (e.g. mle_pua_registry_write) usually don't carry it; fall back to
		// the enriched registry object the event enricher always populates
		// for registry telemetry (abstractPath -> path -> rawPath), plus the
		// value name when present so FP triage can pinpoint the entry.
		{
			try
			{
				std::string sRegTitle;
				if (vEvent.has("registryDeleteTarget"))
					sRegTitle = std::string(vEvent["registryDeleteTarget"]);
				if ((sRegTitle.empty() || sRegTitle == "<undefined>" || sRegTitle == "null")
					&& vEvent.has("registryDeleteTargetRaw"))
				{
					const std::string sRawTitle = std::string(vEvent["registryDeleteTargetRaw"]);
					if (!sRawTitle.empty() && sRawTitle != "<undefined>" && sRawTitle != "null")
						sRegTitle = sRawTitle;
				}
				if (sRegTitle.empty() || sRegTitle == "<undefined>" || sRegTitle == "null")
				{
					sRegTitle = tryPaths({
						"registry.abstractPath",
						"registry.path",
						"registry.rawPath"
					});
				}
				if (!sRegTitle.empty() && sRegTitle != "<undefined>" && sRegTitle != "null")
				{
					const std::string sRegValue = extractValidPath("registry.name");
					if (!sRegValue.empty())
						sRegTitle += " [" + sRegValue + "]";
					sTitle += (sTitle.empty() ? "" : " | reg: ") + sRegTitle;
				}
			}
			catch (...) {}
		}

		// Kernel-stack attribution (stall diagnostics): the driver ships raw
		// return addresses in file.kernelStack; resolve them to
		// module!export chains (no PDB engine needed) so a file stall names
		// its filter right in the title. Raw hex stays in the event for
		// offline forensics; resolution runs only here (detections), never
		// per telemetry packet.
		{
			try
			{
				// Preferred: parse-time resolution (libsysmon) already stored
				// the flat kernelStackSymbols string. Fall back to resolving
				// the raw hex here for events that bypassed parse (e.g.
				// pattern-created or directly injected detections).
				std::string sResolved;
				if (auto optS = variant::getByPathSafe(vEvent, "kernelStackSymbols"))
					sResolved = std::string(optS.value());
				if ((sResolved.empty() || sResolved == "<undefined>" || sResolved == "null"))
				{
					std::string sRawStack;
					if (auto optK = variant::getByPathSafe(vEvent, "file.kernelStack"))
						sRawStack = std::string(optK.value());
					if (!sRawStack.empty() && sRawStack != "<undefined>" && sRawStack != "null")
					{
						uint32_t nStackPid = 0;
						if (nGid != 0)
							nStackPid = static_cast<uint32_t>(nGid);
						else if (auto optPid = variant::getByPathSafe(vEvent, "process.pid"))
						{
							try { nStackPid = static_cast<uint32_t>(optPid.value()); }
							catch (...) {}
						}
						sResolved = kstack::resolveStackForPid(sRawStack, nStackPid, 6);
						if (!sResolved.empty())
							vEvent.put("kernelStackSymbols", sResolved);
					}
				}
				if (!sResolved.empty() && sResolved != "<undefined>" && sResolved != "null")
					sTitle += (sTitle.empty() ? "" : " | kstack: ") + sResolved;
			}
			catch (...) {}
		}

		if (!sTitle.empty())
			vEvent.put("title", sTitle);
			
			if (!s_fProtectionPaused.load() && bStaticConfirmedMalicious)
			{
				// 0. PUM revert (policy "registryRevert"): restore the values the
				// GID changed before it is killed. nGid is already 0 here when the
				// FLS cloud verdict or company whitelist trusted the writer and no
				// untrusted ancestor was found, so a trusted change stays.
				{
					bool bRegistryRevert = false;
					if (auto optRevert = variant::getByPathSafe(vEvent, "registryRevert"))
					{
						try {
							auto vRevert = optRevert.value();
							if (vRevert.getType() == variant::ValueType::Boolean)
								bRegistryRevert = static_cast<bool>(vRevert);
						} catch (...) {}
					}
					if (bRegistryRevert)
					{
						if (nGid > 0)
							revertRegistryChangesForGid(nGid);
						else
							LOGLVL(Critical, FMT("detnotif: PUM revert skipped: writer trusted (FLS cloud / company whitelist)"));
					}
				}

				if (nGid > 0)
				{
					HANDLE hDev = ::CreateFileW(L"\\\\.\\{157980D8-09B4-4580-B8B6-D32971D056DA}",
						GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 
						NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
					if (hDev != INVALID_HANDLE_VALUE)
					{
						struct COM_MESSAGE {
							ULONG msgType;
							ULONG pid;
							ULONGLONG gid;
							WCHAR path[520];
							WCHAR quarantinePath[520];
						};
						
						COM_MESSAGE msg = {0};
						msg.msgType = 6; // MESSAGE_KILL_ONLY_GID
						msg.gid = nGid;
						
						DWORD retBytes = 0;
						uint32_t output = 0;
						DWORD IOCTL_OWLY = (0x00000022 << 16) | (0 << 14) | (0x921 << 2) | 0; // CTL_CODE(FILE_DEVICE_UNKNOWN, 0x921, METHOD_BUFFERED, FILE_ANY_ACCESS)
						
						if (::DeviceIoControl(hDev, IOCTL_OWLY, &msg, sizeof(msg), &output, sizeof(output), &retBytes, NULL))
							LOGLVL(Critical, FMT("detnotif: successfully KILLED malicious process GID=" << nGid << " via edrdrv IOCTL"));
						else
							LOGLVL(Critical, FMT("detnotif: FAILED to kill malicious process GID=" << nGid << " via edrdrv IOCTL. err=" << ::GetLastError()));
							
						::CloseHandle(hDev);
					}
				else
				{
					LOGLVL(Critical, FMT("detnotif: Could not open edrdrv IOCTL device to kill GID=" << nGid));
				}
			}

			// 1b. Second-layer PUA or Malware registry cleanup: delete the offending key
			// when revert_registry missed it. Driven by the PTM
			// "registryDeleteTarget" event field, falling back to
			// "registryDeleteTargetRaw" when abstractPath is empty;
			// independent of file quarantine.
			if ((nGid > 0 || !sPath.empty())
				&& (vEvent.has("registryDeleteTarget") || vEvent.has("registryDeleteTargetRaw")))
			{
				try
				{
					std::string sRegTarget;
					if (vEvent.has("registryDeleteTarget"))
						sRegTarget = std::string(vEvent["registryDeleteTarget"]);
					if ((sRegTarget.empty() || sRegTarget == "<undefined>" || sRegTarget == "null")
						&& vEvent.has("registryDeleteTargetRaw"))
					{
						const std::string sRaw = std::string(vEvent["registryDeleteTargetRaw"]);
						if (!sRaw.empty() && sRaw != "<undefined>" && sRaw != "null")
							sRegTarget = sRaw;
					}
					if (!sRegTarget.empty() && sRegTarget != "<undefined>" && sRegTarget != "null")
						deleteRegistryTreeKey(sRegTarget);
				}
				catch (...) {}
			}

			// Restore victim files & delete encrypted ransomware artifacts
				// Use the LEAF process PID (actual malicious actor) for rollback.
				// Prefer: processes[-1] > childProcess > process  (same priority as GID resolution above)
				int64_t nShieldPid = 0;
				if (vEvent.has("processes"))
				{
					try {
						auto vSeq = vEvent.get("processes");
						if (vSeq.getType() == variant::ValueType::Sequence && vSeq.getSize() > 0)
						{
							auto vLeaf = vSeq[vSeq.getSize() - 1];
							if (vLeaf.has("pid"))
								nShieldPid = static_cast<int64_t>(vLeaf["pid"]);
						}
					} catch (...) {}
				}
				if (nShieldPid <= 0)
				{
					if (auto opt = getByPathSafe(vEvent, "childProcess.pid"))
						try { nShieldPid = static_cast<int64_t>(opt.value()); } catch (...) {}
				}
				if (nShieldPid <= 0)
				{
					if (auto opt = getByPathSafe(vEvent, "process.pid"))
						try { nShieldPid = static_cast<int64_t>(opt.value()); } catch (...) {}
				}

				// 0b. Shell link restore (policy "shellLinkRestore*"): a hijacked
				// shortcut rewritten to a clean registered start command needs no
				// quarantine; without one it falls through to the quarantine below.
				if (!sPath.empty() && vEvent.has("shellLinkRestore") && restoreShellLinkFromEvent(vEvent, sPath))
					sPath.clear();

				// 1. First: Quarantine the malicious binary and register it in the malware database
				if (!sPath.empty())
				{
					if (nVerdict == 1)
					{
						LOGLVL(Detailed, FMT("detnotif: Target <" << sPath << "> is Trusted (verdict=1). KILL ONLY. Skipping quarantine."));
					}
					else
					{
						std::string sDos = NtPathToDosPathString(sPath);

						std::string sHash;
						for (const char* hField : {
							"childProcess.imageHash",
							"process.imageFile.imageHash",
							"process.imageHash",
							"file.rawHash",
							"file.hash",
							"imageHash",
							"hash"
						})
						{
							if (auto optH = getByPathSafe(vEvent, hField))
							{
								std::string h = std::string(optH.value());
								if (!h.empty() && h != "<undefined>" && h != "null")
								{
									sHash = h;
									break;
								}
							}
						}

						// Persistently remember this malware across restarts & blacklist in driver,
						// unless the rule says the path itself is not malicious (policy
						// "blacklistTarget": false - e.g. a hijacked browser shortcut: the
						// user's clean shortcut may come back to that same path).
						bool bBlacklistTarget = true;
						if (auto optBl = variant::getByPathSafe(vEvent, "blacklistTarget"))
						{
							try {
								auto vBl = optBl.value();
								if (vBl.getType() == variant::ValueType::Boolean)
									bBlacklistTarget = static_cast<bool>(vBl);
							} catch (...) {}
						}
						if (bBlacklistTarget)
							recordMalwareDetection(sDos, sHash);

						{
							// s_quarantinedPaths is guarded by s_mtxMalwareDb and was
							// already updated by recordMalwareDetection above; inserting
							// it again here under this other lock raced isKnownMalware.
							std::scoped_lock _lock(s_mtxQuarantineLock);
							if (nGid != 0) s_quarantinedPids[nGid] = sDos;
							if (nShieldPid > 0) s_quarantinedPids[static_cast<uint64_t>(nShieldPid)] = sDos;
							if (nRootMalwarePid > 0) s_quarantinedPids[static_cast<uint64_t>(nRootMalwarePid)] = sDos;
						}

						// Always execute quarantine on detected malware
						std::string sQuarantineReason;
						{
							auto cleanTag = [](const std::string& s) -> std::string {
								return (!s.empty() && s != "<undefined>" && s != "null") ? s : std::string();
							};
							sQuarantineReason = cleanTag(vEvent.get("threatName", std::string()));
							if (sQuarantineReason.empty())
								sQuarantineReason = cleanTag(sScanThreatName);
							if (sQuarantineReason.empty())
							{
								std::string sEvType = cleanTag(vEvent.get("type", std::string()));
								if (sEvType.empty())
									sEvType = cleanTag(vEvent.get("eventType", std::string()));
								if (sEvType == "MLE_FLS_MALICIOUS_VERDICT")
								{
									bool bFlsVerdictMal = bFlsMalicious;
									if (!bFlsVerdictMal)
									{
										for (const char* flsKey : { "file.fls.verdict", "process.imageFile.fls.verdict" })
										{
											if (auto optFv = variant::getByPathSafe(vEvent, flsKey))
											{
												try {
													if (static_cast<int64_t>(optFv.value()) == 2)
													{
														bFlsVerdictMal = true;
														break;
													}
												} catch (...) {}
											}
										}
									}
									sQuarantineReason = bFlsVerdictMal
										? "OpenEDR FLS Malicious Verdict"
										: "OpenEDR Malicious Verdict";
								}
								else if (!sEvType.empty())
									sQuarantineReason = sEvType;
							}
							if (sQuarantineReason.empty())
								sQuarantineReason = "OpenEDR Threat Detection";
						}

						HMODULE hDll = getOwlyshieldModule();
						if (hDll != nullptr)
						{
							typedef int32_t (*QuarantineWithReasonFn)(const uint8_t*, uint32_t, const uint8_t*, uint32_t);
							typedef int32_t (*QuarantineFn)(const uint8_t*, uint32_t);
							auto fnQR = (QuarantineWithReasonFn)::GetProcAddress(hDll, "owlyshield_dll_quarantine_file_with_reason");
							auto fnQ = (fnQR == nullptr)
								? (QuarantineFn)::GetProcAddress(hDll, "owlyshield_dll_quarantine_file")
								: nullptr;
							if (fnQR != nullptr || fnQ != nullptr)
							{
								int32_t qRes = (fnQR != nullptr)
									? fnQR(
										reinterpret_cast<const uint8_t*>(sDos.data()),
										static_cast<uint32_t>(sDos.size()),
										reinterpret_cast<const uint8_t*>(sQuarantineReason.data()),
										static_cast<uint32_t>(sQuarantineReason.size()))
									: fnQ(
										reinterpret_cast<const uint8_t*>(sDos.data()),
										static_cast<uint32_t>(sDos.size()));

								if (qRes == 0)
								{
									LOGLVL(Critical, FMT("detnotif: owlyshield quarantined malware <" << sDos << "> reason=<" << sQuarantineReason << ">"));
								}
								else
								{
									LOGLVL(Critical, FMT("detnotif: owlyshield quarantine FAILED for <" << sDos << "> reason=<" << sQuarantineReason << "> result=" << qRes << "; delegating to kernel reboot delete"));
									HANDLE hGuiPipe = ::CreateFileW(L"\\\\.\\pipe\\HydraHipEvent",
										GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
									if (hGuiPipe != INVALID_HANDLE_VALUE)
									{
										std::string pipeMsg = "THREAT_ALERT:Malicious file locked! Please restart your computer to complete removal.|" + sDos + "|1\n";
										DWORD written = 0;
										::WriteFile(hGuiPipe, pipeMsg.data(), static_cast<DWORD>(pipeMsg.size()), &written, NULL);
										::CloseHandle(hGuiPipe);
									}
								}
							}
							else
							{
								LOGLVL(Critical, "detnotif: owlyshield_ransom.dll loaded, but owlyshield_dll_quarantine_file function not found! Delegating to kernel reboot delete");
								HANDLE hGuiPipe = ::CreateFileW(L"\\\\.\\pipe\\HydraHipEvent",
									GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
								if (hGuiPipe != INVALID_HANDLE_VALUE)
								{
									std::string pipeMsg = "THREAT_ALERT:Malicious file locked! Please restart your computer to complete removal.|" + sDos + "|1\n";
									DWORD written = 0;
									::WriteFile(hGuiPipe, pipeMsg.data(), static_cast<DWORD>(pipeMsg.size()), &written, NULL);
									::CloseHandle(hGuiPipe);
								}
							}
							::FreeLibrary(hDll);
						}
						else
						{
							LOGLVL(Critical, "detnotif: FAILED to load owlyshield_ransom.dll! Delegating to kernel reboot delete");
							HANDLE hGuiPipe = ::CreateFileW(L"\\\\.\\pipe\\HydraHipEvent",
								GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
							if (hGuiPipe != INVALID_HANDLE_VALUE)
							{
								std::string pipeMsg = "THREAT_ALERT:Malicious file locked! Please restart your computer to complete removal.|" + sDos + "|1\n";
								DWORD written = 0;
								::WriteFile(hGuiPipe, pipeMsg.data(), static_cast<DWORD>(pipeMsg.size()), &written, NULL);
								::CloseHandle(hGuiPipe);
							}
						}
					}
				}

				// 2. Second: Execute rollback for victim files (now aware that the malware binary is blacklisted)
				if (nRootMalwarePid > 0)
					EventEnricher::rollbackRansomBackups(nRootMalwarePid);
				if (nShieldPid > 0 && nShieldPid != nRootMalwarePid)
					EventEnricher::rollbackRansomBackups(nShieldPid);
				if (nGid > 0 && nGid != static_cast<uint64_t>(nShieldPid) && nGid != static_cast<uint64_t>(nRootMalwarePid))
					EventEnricher::rollbackRansomBackups(static_cast<int64_t>(nGid));
				else if (sPath.empty())
				{
					// Neither a quarantine target nor a process to kill/roll back: the
					// event reached us without process information (see sourceImagePath /
					// sourceProcessPid in the event for what the policy fired on).
					LOGLVL(Critical, "detnotif: <" << vEvent.get("type", "<undefined>") << "> carries no quarantine target and no process (gid=" << nGid
						<< "); nothing was killed or quarantined");
				}
			}
			else
			{
				LOGLVL(Detailed, "detnotif: Protection is PAUSED. Suppressed kill, quarantine, and rollback.");
			}
		}

		{
			std::scoped_lock _lock(m_mtxStorage);

			int64_t nId = ++m_nLastId;
			Variant vEntry = Dictionary({ {"id", nId}, {"event", vEvent} });
			m_storage.push_back(std::move(vEntry));

			while (m_storage.size() > m_nMaxSize)
				m_storage.pop_front();
		}

		LOGLVL(Detailed, "Detection event <" << vEvent.get("type", "<undefined>") << "> is stored (id <" << m_nLastId << ">)");

		// VirusKov behavior telemetry (dashboard "EDR Telemetry"): owlyshield sends the
		// detection on its own thread; this call only hands the JSON over.
		try
		{
			HMODULE hOwly = getOwlyshieldModule();
			if (!hOwly) hOwly = getOwlyshieldModule();
			if (hOwly)
			{
				typedef int32_t (*StreamDetectionFn)(const uint8_t*, uint32_t);
				auto fnStream = (StreamDetectionFn)::GetProcAddress(hOwly, "owlyshield_stream_detection");
				if (fnStream)
				{
					std::string sJson = variant::serializeToJson(vEvent, variant::JsonFormat::SingleLine);
					if (!sJson.empty())
						fnStream(reinterpret_cast<const uint8_t*>(sJson.data()), static_cast<uint32_t>(sJson.size()));
				}
				else
					LOGLVL(Detailed, "detnotif: owlyshield_ransom.dll has no owlyshield_stream_detection (older build); detection not sent to VirusKov");
			}
		}
		catch (...)
		{
			LOGLVL(Detailed, "detnotif: sending the detection to VirusKov failed");
		}
		return {};
	}

	if (vCommand == "getDetections")
	{
		int64_t nLastId = 0;
		if (vParams.isDictionaryLike())
			nLastId = vParams.get("lastId", nLastId);

		Variant vEvents = Sequence();
		{
			std::scoped_lock _lock(m_mtxStorage);
			for (const auto& vEntry : m_storage)
			{
				if (static_cast<int64_t>(vEntry["id"]) > nLastId)
					vEvents.push_back(vEntry);
			}
		}

		LOGLVL(Debug, "Send <" << vEvents.getSize() << "> detection event(s) after id <" << nLastId << ">");
		return Dictionary({ {"lastId", m_nLastId}, {"events", vEvents} });
	}

	if (vCommand == "getLastDetectionId")
	{
		std::scoped_lock _lock(m_mtxStorage);
		return Dictionary({ {"lastId", m_nLastId} });
	}

	if (vCommand == "setProtectionPaused")
	{
		bool fPaused = false;
		if (vParams.isDictionaryLike())
			fPaused = vParams.get("paused", false);

		s_fProtectionPaused.store(fPaused);

		HMODULE hDll = getOwlyshieldModule();
		if (hDll)
		{
			if (fPaused)
			{
				typedef int32_t (*StopFn)();
				if (auto fn = (StopFn)::GetProcAddress(hDll, "owlyshield_dll_stop_protection"))
					fn();
			}
			else
			{
				typedef int32_t (*StartFn)();
				if (auto fn = (StartFn)::GetProcAddress(hDll, "owlyshield_dll_start_protection"))
					fn();
			}
		}

		LOGLVL(Critical, FMT("detnotif RPC: protection PAUSED state set to " << (fPaused ? "TRUE" : "FALSE")));
		return Dictionary({ {"success", true}, {"paused", fPaused} });
	}

	if (vCommand == "getProtectionStatus")
	{
		return Dictionary({ {"paused", s_fProtectionPaused.load()} });
	}

	if (vCommand == "getMitmStatus")
	{
		bool fEnabled = false;
		HMODULE hDll = getOwlyshieldModule();
		if (hDll)
		{
			typedef int32_t (*GetMitmFn)();
			if (auto fn = (GetMitmFn)::GetProcAddress(hDll, "owlyshield_firewall_get_mitm_enabled"))
				fEnabled = (fn() == 1);
		}
		return Dictionary({ {"enabled", fEnabled} });
	}

	if (vCommand == "setMitmEnabled")
	{
		bool fEnabled = true;
		if (vParams.isDictionaryLike())
			fEnabled = vParams.get("enabled", true);

		int nResult = 0;
		HMODULE hDll = getOwlyshieldModule();
		if (hDll)
		{
			typedef int32_t (*SetMitmFn)(uint8_t);
			if (auto fn = (SetMitmFn)::GetProcAddress(hDll, "owlyshield_firewall_set_mitm_enabled"))
				nResult = fn(fEnabled ? 1 : 0);
		}

		const bool fApplied = (fEnabled && nResult == 1);
		LOGLVL(Critical, FMT("detnotif RPC: firewall MITM interception set to " << (fApplied ? "ENABLED" : "DISABLED")));
		return Dictionary({ {"success", nResult == 1}, {"enabled", fApplied} });
	}

	// Adds a host to the TLS proxy bypass list (tls_proxy.bypass_hosts) of the
	// firewall engine: hosts of applications that pin their certificates must
	// not be intercepted while "MITM All Traffic" is enabled.
	// Result codes of the engine: 1 - added, 2 - already in the list,
	// 0 - engine is not running, -1 - not a host name.
	if (vCommand == "addMitmBypassHost")
	{
		std::string sHost;
		if (vParams.isDictionaryLike())
			sHost = vParams.get("host", std::string());

		int nResult = 0;
		HMODULE hDll = getOwlyshieldModule();
		if (hDll)
		{
			typedef int32_t (*AddBypassHostFn)(const char*);
			if (auto fn = (AddBypassHostFn)::GetProcAddress(hDll, "owlyshield_firewall_add_bypass_host"))
				nResult = fn(sHost.c_str());
		}

		LOGLVL(Critical, FMT("detnotif RPC: firewall MITM bypass host <" << sHost << "> result " << nResult));
		return Dictionary({ {"success", nResult == 1 || nResult == 2}, {"added", nResult == 1}, {"code", nResult} });
	}

	// Toggles whether "MITM All Traffic" also intercepts the user's bypass hosts
	// (tls_proxy.ignore_bypass_hosts). Meaningless while mitm_all_traffic is off:
	// in targeted mode the bypass list is the opt-out and always wins.
	if (vCommand == "setIgnoreMitmBypassHosts")
	{
		bool fEnabled = true;
		if (vParams.isDictionaryLike())
			fEnabled = vParams.get("enabled", true);

		int nResult = 0;
		HMODULE hDll = getOwlyshieldModule();
		if (hDll)
		{
			typedef int32_t (*SetIgnoreBypassFn)(uint8_t);
			if (auto fn = (SetIgnoreBypassFn)::GetProcAddress(hDll, "owlyshield_firewall_set_ignore_bypass_hosts"))
				nResult = fn(fEnabled ? 1 : 0);
		}

		LOGLVL(Critical, FMT("detnotif RPC: firewall MITM ignore_bypass_hosts set to " << (nResult == 1 && fEnabled ? "ENABLED" : "DISABLED")));
		return Dictionary({ {"success", nResult == 1}, {"enabled", nResult == 1 && fEnabled} });
	}

	if (vCommand == "getIgnoreMitmBypassHosts")
	{
		bool fEnabled = false;
		HMODULE hDll = getOwlyshieldModule();
		if (hDll)
		{
			typedef int32_t (*GetIgnoreBypassFn)();
			if (auto fn = (GetIgnoreBypassFn)::GetProcAddress(hDll, "owlyshield_firewall_get_ignore_bypass_hosts"))
				fEnabled = (fn() == 1);
		}
		return Dictionary({ {"enabled", fEnabled} });
	}

	if (vCommand == "getCloudWaitStatus" || vCommand == "getRiskyModeStatus")
	{
		bool fEnabled = true;
		HMODULE hDll = getOwlyshieldModule();
		if (hDll)
		{
			typedef int32_t (*GetCloudWaitFn)();
			auto fn = (GetCloudWaitFn)::GetProcAddress(hDll, "owlyshield_firewall_get_cloud_wait_mode");
			if (!fn)
				fn = (GetCloudWaitFn)::GetProcAddress(hDll, "owlyshield_firewall_get_risky_mode");
			if (fn)
				fEnabled = (fn() == 1);
		}
		return Dictionary({ {"enabled", fEnabled} });
	}

	if (vCommand == "setCloudWaitEnabled" || vCommand == "setRiskyModeEnabled")
	{
		bool fEnabled = true;
		if (vParams.isDictionaryLike())
			fEnabled = vParams.get("enabled", true);

		int nResult = 0;
		HMODULE hDll = getOwlyshieldModule();
		if (hDll)
		{
			typedef int32_t (*SetCloudWaitFn)(uint8_t);
			auto fn = (SetCloudWaitFn)::GetProcAddress(hDll, "owlyshield_firewall_set_cloud_wait_mode");
			if (!fn)
				fn = (SetCloudWaitFn)::GetProcAddress(hDll, "owlyshield_firewall_set_risky_mode");
			if (fn)
				nResult = fn(fEnabled ? 1 : 0);
		}

		const bool fApplied = (fEnabled && nResult == 1);
		LOGLVL(Critical, FMT("detnotif RPC: firewall Cloud Wait Mode set to " << (fApplied ? "ENABLED" : "DISABLED")));
		return Dictionary({ {"success", nResult == 1}, {"enabled", fApplied} });
	}

	// Reputation screen: cloud verdicts for file hashes, display only.
	// No quarantine, no block, no DB writes. Unknown service/hash yields 3.
	if (vCommand == "getFileReputationBulk")
	{
		Variant vOut = Sequence();
		auto pFls = queryInterface<cmd::cloud::fls::IFlsClient>(queryService("flsService"));
		if (vParams.isDictionaryLike() && vParams.has("paths"))
		{
			auto vPaths = vParams.get("paths");
			if (vPaths.getType() == variant::ValueType::Sequence)
			{
				openedr_static::WriteLog("rpc", "getFileReputationBulk received " +
					std::to_string(vPaths.getSize()) + " path(s)");
				for (size_t i = 0; i < vPaths.getSize() && vOut.getSize() < 200; ++i)
				{
					try
					{
					std::string sPath = vPaths[i];
					if (sPath.empty())
						continue;
					std::string sHash;
					std::string sLocalHash;
					int nVerdict = s_unknownReputationVerdict.load(std::memory_order_relaxed);
					const bool fHashed = !bulkHashOverBudget(sPath);
					if (fHashed)
						sLocalHash = sha256HexOfFileUtf8(sPath);
					int nLocal = s_staticUnknownVerdict.load(std::memory_order_relaxed);
					std::string sLocalName;
					// The local scan hashes the file with SHA-1 and asks FLS itself;
					// its answer is reused below instead of hashing and asking again
					// (a batch is handled file by file, and the GUI waits for all of it).
					CloudScanDetail localDetail;
					try
					{
						int nCached = getCachedFileVerdictWithName(sPath, sLocalName);
						if (nCached > 0)
						{
							nLocal = nCached;
						}
						else if (DetectionNotifier::isKnownMalware(sPath, sLocalHash))
						{
							sLocalName = "Previously recorded VirusKov detection";
							nLocal = s_malwareVerdict.load(std::memory_order_relaxed);
						}
						else if (s_enableCloud.load(std::memory_order_relaxed))
						{
							int nScanned = DetectionNotifier::scanFileWithLocalEngines(sPath, sLocalName, &localDetail);
							if (nScanned == s_cleanVerdict.load(std::memory_order_relaxed) ||
								nScanned == s_malwareVerdict.load(std::memory_order_relaxed) ||
								nScanned == 3)
							{
								nLocal = nScanned;
							}
						}
					}
					catch (...) {}
					if (fHashed)
					{
						if (localDetail.nFlsVerdict >= 0 && !localDetail.sSha1.empty())
						{
							sHash = localDetail.sSha1;
							nVerdict = localDetail.nFlsVerdict;
						}
						else
						{
							sHash = sha1HexOfFileUtf8(sPath);
							if (!sHash.empty())
							{
								if (pFls)
								{
									try
									{
										auto v = pFls->getFileVerdict(sHash);
										nVerdict = static_cast<int>(v);
									}
									catch (...)
									{
										nVerdict = s_staticUnknownVerdict.load(std::memory_order_relaxed);
									}
								}
								else
								{
									nVerdict = s_staticUnknownVerdict.load(std::memory_order_relaxed);
								}
							}
						}
					}
					vOut.push_back(Dictionary({
						{"path", sPath}, {"hash", sHash}, {"sha256", sLocalHash},
						{"verdict", nVerdict}, {"local", nLocal}, {"viruskov", nLocal},
						{"local_name", sLocalName}, {"viruskov_name", sLocalName} }));
					}
					catch (...) {}
				}
			}
		}
		return Dictionary({ {"results", vOut} });
	}

	// Verdict screen: running processes enriched by every engine
	// (process provider info + FLS cloud verdict + openedr_static memory scan).
	if (vCommand == "getProcessReputation")
	{
		Variant vOut = Sequence();
		auto pProc = queryInterface<sys::win::IProcessInformation>(queryService("processDataProvider"));
		auto pFls = queryInterface<cmd::cloud::fls::IFlsClient>(queryService("flsService"));

		HANDLE hSnap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
		if (hSnap != INVALID_HANDLE_VALUE)
		{
			PROCESSENTRY32W pe = {};
			pe.dwSize = sizeof(pe);
			for (BOOL ok = ::Process32FirstW(hSnap, &pe); ok && vOut.getSize() < 400;
				ok = ::Process32NextW(hSnap, &pe))
			{
				if (pe.th32ProcessID == 0 || pe.th32ProcessID == 4)
					continue;

				try
				{
					std::string sPath, sHash, sUser;
					if (pProc)
					{
						try
						{
							auto vInfo = pProc->enrichProcessInfo(
								Dictionary({ {"pid", static_cast<int64_t>(pe.th32ProcessID)} }));
							try { sPath = std::string(vInfo["imagePath"]); } catch (...) {}
							if (sPath.empty())
							{
								try { sPath = std::string(vInfo["path"]); } catch (...) {}
							}
							try { sHash = std::string(vInfo["imageHash"]); } catch (...) {}
							if (sHash.empty())
							{
								try { sHash = std::string(vInfo["hash"]); } catch (...) {}
							}
							try { sUser = std::string(vInfo["userName"]); } catch (...) {}
						}
						catch (...) {}
					}

					if (sPath.empty())
					{
						HANDLE hProc = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
						if (hProc)
						{
							wchar_t szImg[MAX_PATH * 2] = {};
							DWORD dwSz = sizeof(szImg) / sizeof(szImg[0]);
							typedef BOOL (WINAPI *QueryFullProcessImageNameWFn)(HANDLE, DWORD, LPWSTR, PDWORD);
							static auto fnQuery = (QueryFullProcessImageNameWFn)::GetProcAddress(
								::GetModuleHandleW(L"kernel32.dll"), "QueryFullProcessImageNameW");
							if (fnQuery && fnQuery(hProc, 0, szImg, &dwSz))
							{
								int nLen = ::WideCharToMultiByte(CP_UTF8, 0, szImg, -1, nullptr, 0, nullptr, nullptr);
								if (nLen > 1)
								{
									sPath.resize(nLen - 1);
									::WideCharToMultiByte(CP_UTF8, 0, szImg, -1, &sPath[0], nLen, nullptr, nullptr);
								}
							}
							::CloseHandle(hProc);
						}
					}
					if (sPath.empty() && pe.szExeFile[0] != L'\0')
					{
						int nLen = ::WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, nullptr, 0, nullptr, nullptr);
						if (nLen > 1)
						{
							sPath.resize(nLen - 1);
							::WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, &sPath[0], nLen, nullptr, nullptr);
						}
					}
					if (sPath.empty())
						continue;

					std::string sLocalHash = sha256HexOfFileUtf8(sPath);
					if (sHash.empty() && !sPath.empty())
					{
						sHash = sha1HexOfFileUtf8(sPath);
					}

					int nVerdict = 3;
					if (!sHash.empty() && pFls)
					{
						try
						{
							nVerdict = static_cast<int>(pFls->getFileVerdict(sHash));
						}
						catch (...) {}
					}

					int nLocal = 4;
					std::string sLocalName;
					try
					{
						if (!sPath.empty() && DetectionNotifier::isKnownMalware(sPath, sLocalHash))
						{
							sLocalName = "Previously recorded VirusKov detection";
							nLocal = 2;
						}
					}
					catch (...) {}

					if (nLocal != 2)
					{
						DetectionNotifier::CloudScanDetail detail;
						const int nCached = DetectionNotifier::getCachedFileVerdict(sPath, &detail);
						if (nCached == 2)
						{
							nLocal = 2;
							sLocalName = !detail.sViruskovName.empty()
								? detail.sViruskovName
								: "Previously recorded VirusKov detection";
						}
						else if (nCached == 1 && nLocal == 4)
						{
							nLocal = 1;
						}
						else if (nCached == 3 && nLocal == 4)
						{
							nLocal = 3;
							sLocalName = !detail.sViruskovName.empty()
								? detail.sViruskovName
								: "Suspicious";
						}
					}

					if (nLocal == 2 && nVerdict != 2)
					{
						nVerdict = 2;
					}

					vOut.push_back(Dictionary({
						{"pid", static_cast<int64_t>(pe.th32ProcessID)},
						{"path", sPath}, {"hash", sHash}, {"sha256", sLocalHash},
						{"user", sUser}, {"verdict", nVerdict},
						{"local", nLocal}, {"viruskov", nLocal},
						{"local_name", sLocalName}, {"viruskov_name", sLocalName} }));
				}
				catch (...) {}
			}
			::CloseHandle(hSnap);
		}
		return Dictionary({ {"results", vOut} });
	}

	if (vCommand == "createAnalysisReport")
	{
		typedef int32_t (*CreateAnalysisReportFn)(char*, uint32_t);
		HMODULE hDll = getOwlyshieldModule();
		if (!hDll)
			hDll = getOwlyshieldModule();
		if (!hDll)
		{
			return Dictionary({
				{"ok", false},
				{"error", "owlyshield_ransom.dll is not loaded"}
			});
		}
		auto fnReport = reinterpret_cast<CreateAnalysisReportFn>(
			::GetProcAddress(hDll, "owlyshield_dll_create_analysis_report"));
		if (!fnReport)
		{
			return Dictionary({
				{"ok", false},
				{"error", "owlyshield_dll_create_analysis_report export not found"}
			});
		}
		char szPath[1024] = {};
		const int32_t rc = fnReport(szPath, static_cast<uint32_t>(sizeof(szPath)));
		if (rc == 0 && szPath[0] != '\0')
		{
			return Dictionary({
				{"ok", true},
				{"path", std::string(szPath)}
			});
		}
		return Dictionary({
			{"ok", false},
			{"error", "failed to create system analysis report"}
		});
	}

	if (vCommand == "quarantineFile")
	{
		std::string sPath;
		std::string sReason = "Quarantined by User (OpenEDR)";
		if (vParams.isDictionaryLike())
		{
			sPath = vParams.get("path", sPath);
			std::string sCustomReason = vParams.get("reason", std::string());
			if (sCustomReason.empty())
				sCustomReason = vParams.get("detection", std::string());
			if (!sCustomReason.empty())
				sReason = sCustomReason;
		}
		if (sPath.empty())
			return Dictionary({ {"success", false}, {"error", "empty path"} });
		std::string sHash = sha256HexOfFileUtf8(sPath);
		int nResult = -1;
		HMODULE hDll = getOwlyshieldModule();
		if (!hDll) hDll = getOwlyshieldModule();
		if (hDll)
		{
			typedef int32_t (*QuarantineWithReasonFn)(const uint8_t*, uint32_t, const uint8_t*, uint32_t);
			typedef int32_t (*QuarantineFn)(const uint8_t*, uint32_t);
			if (auto fnQR = (QuarantineWithReasonFn)::GetProcAddress(hDll, "owlyshield_dll_quarantine_file_with_reason"))
			{
				nResult = fnQR(
					reinterpret_cast<const uint8_t*>(sPath.c_str()), static_cast<uint32_t>(sPath.size()),
					reinterpret_cast<const uint8_t*>(sReason.c_str()), static_cast<uint32_t>(sReason.size()));
			}
			else if (auto fn = (QuarantineFn)::GetProcAddress(hDll, "owlyshield_dll_quarantine_file"))
			{
				nResult = fn(reinterpret_cast<const uint8_t*>(sPath.c_str()), static_cast<uint32_t>(sPath.size()));
			}
		}
		if (nResult == 0)
		{
			DetectionNotifier::recordMalwareDetection(sPath, sHash);
			LOGLVL(Critical, FMT("detnotif RPC: quarantined file <" << sPath << "> reason=<" << sReason << "> on user request"));
			return Dictionary({ {"success", true} });
		}
		return Dictionary({ {"success", false} });
	}

	if (vCommand == "setZeroTrustEnabled")
	{
		bool bEnabled = false;
		if (vParams.isDictionaryLike())
			bEnabled = vParams.get("enabled", bEnabled);
		DetectionNotifier::setZeroTrustEnabled(bEnabled);
		return Dictionary({ {"success", true}, {"enabled", bEnabled} });
	}

	if (vCommand == "getZeroTrustStatus")
	{
		return Dictionary({ {"enabled", DetectionNotifier::isZeroTrustEnabled()} });
	}

	if (vCommand == "setScannerConfig")
	{
		if (vParams.isDictionaryLike())
		{
			if (vParams.has("enableCloud"))
				s_enableCloud.store(vParams.get("enableCloud", true), std::memory_order_relaxed);
			if (vParams.has("cloudFirst"))
				s_cloudFirst.store(vParams.get("cloudFirst", false), std::memory_order_relaxed);
			if (vParams.has("preferCloudScan"))
				s_cloudFirst.store(vParams.get("preferCloudScan", false), std::memory_order_relaxed);
			if (vParams.has("cleanVerdict"))
				s_cleanVerdict.store(vParams.get("cleanVerdict", 1), std::memory_order_relaxed);
			if (vParams.has("malwareVerdict"))
				s_malwareVerdict.store(vParams.get("malwareVerdict", 2), std::memory_order_relaxed);
			if (vParams.has("unknownVerdictDefault"))
				s_unknownVerdictDefault.store(vParams.get("unknownVerdictDefault", 0), std::memory_order_relaxed);
		}
		return Dictionary({
			{"success", true},
			{"enableCloud", s_enableCloud.load()},
			{"cloudFirst", s_cloudFirst.load()},
			{"cleanVerdict", s_cleanVerdict.load()},
			{"malwareVerdict", s_malwareVerdict.load()}
		});
	}

	if (vCommand == "getScannerConfig")
	{
		return Dictionary({
			{"success", true},
			{"enableCloud", s_enableCloud.load()},
			{"cloudFirst", s_cloudFirst.load()},
			{"cleanVerdict", s_cleanVerdict.load()},
			{"malwareVerdict", s_malwareVerdict.load()},
			{"unknownVerdictDefault", s_unknownVerdictDefault.load()},
			{"unknownReputationVerdict", s_unknownReputationVerdict.load()},
			{"staticUnknownVerdict", s_staticUnknownVerdict.load()}
		});
	}

	error::OperationNotSupported(SL, FMT("Unsupported command <" << vCommand << ">")).throwException();
	TRACE_END(FMT("Error during execution of a command <" << vCommand << ">"));
}

void DetectionNotifier::setZeroTrustEnabled(bool enabled)
{
	zerotrust::ZeroTrustManager::instance().setEnabled(enabled);
	LOGLVL(Critical, FMT("detnotif: Zero Trust Mode is now " << (enabled ? "ENABLED (Lockdown)" : "DISABLED")));
}

bool DetectionNotifier::isZeroTrustEnabled()
{
	return zerotrust::ZeroTrustManager::instance().isEnabled();
}

void DetectionNotifier::addZeroTrustSessionWhitelist(const std::string& path)
{
	zerotrust::ZeroTrustManager::instance().addSessionWhitelist(path);
}

void DetectionNotifier::addRestrictedProcess(uint32_t pid)
{
	zerotrust::ZeroTrustManager::instance().addRestrictedPid(pid);
	LOGLVL(Critical, FMT("detnotif: PID " << pid << " added to Restricted Mode"));
}

bool DetectionNotifier::resumeSuspendedProcess(uint32_t pid)
{
	return zerotrust::ResumeProcessByPid(pid);
}


// Sigma (Hayabusa) scheduled scan.
//
// Defined at the end of the file on purpose: these need the openedr_static
// binding and InitOpenedrStatic, which live further down. Names in an anonymous
// namespace stay visible for the rest of the translation unit, but the definitions have
// to carry the cmd:: qualification to be reachable from the service.
//
// Runs the Sigma (Hayabusa) scan over the live Windows event logs and returns
// the engine's JSON report, or an empty string if the engine is not usable.
//
// This is the scheduled scan. It is also the only thing in the product that
// makes the engine load Hayabusa at all - the per-file scan never touches it -
// so the Sigma rule set is loaded on the first run of this function rather than
// on every service start.
std::string runSigmaEventScan()
{
	InitOpenedrStatic();
	if (!s_openedr.ready.load() || !s_openedr.fnScanSystemEvents)
		return std::string();

	// The engine loads in the background; a scan now would be deferred, and the
	// deferral path exists for per-file work, not for a periodic job that can
	// simply wait its turn.
	if (!openedrEngineReady())
		return std::string();

	char* pszReport = nullptr;
	try
	{
		pszReport = s_openedr.fnScanSystemEvents();
	}
	catch (...)
	{
		return std::string();
	}
	if (!pszReport)
		return std::string();

	std::string sReport(pszReport);
	s_openedr.fnFreeString(pszReport);
	return sReport;
}

void startSigmaScanTimer(unsigned nIntervalMs)
{
	// One timer per process. nIntervalMs == 0 disables it.
	if (nIntervalMs == 0)
		return;
	static std::atomic<bool> s_started{ false };
	if (s_started.exchange(true))
		return;

	try
	{
		std::thread([nIntervalMs]()
		{
			// Wait for the engine rather than spinning on it: until it is up the
			// scan would return nothing anyway, and the first run is the slow one
			// because it loads the Sigma rules.
			int nWaited = 0;
			while (!openedrEngineReady() && nWaited < 30 * 60 * 1000)
			{
				::Sleep(1000);
				nWaited += 1000;
			}
			if (!openedrEngineReady())
			{
				LOGLVL(Critical, "detnotif: Sigma timer gave up waiting for the engine after 30 min");
				return;
			}

			for (ULONGLONG nRun = 1; ; ++nRun)
			{
				const ULONGLONG t0 = ::GetTickCount64();
				const std::string sReport = runSigmaEventScan();
				const ULONGLONG nMs = ::GetTickCount64() - t0;
				if (!sReport.empty())
				{
					// The full report goes to the engine log; the service log only
					// gets the size and the duration so it stays readable.
					openedr_static::WriteLog("sigma-scan",
						"run=" + std::to_string(nRun) + " bytes=" +
						std::to_string(sReport.size()) + " ms=" + std::to_string(nMs));
					LOGLVL(Detailed, FMT("detnotif: Sigma event-log scan run=" << nRun << " bytes=" << sReport.size() << " ms=" << nMs));

					// Stream Sigma detections to Owlyshield / VirusKov Cloud feedback loop
					if (sReport.size() > 2)
					{
						typedef void (*FnStreamSigmaReport)(const char*);
						static FnStreamSigmaReport s_fnStreamSigma = nullptr;
						static std::once_flag s_onceSigma;
						std::call_once(s_onceSigma, []() {
							HMODULE hOwly = getOwlyshieldModule();
							if (!hOwly) hOwly = getOwlyshieldModule();
							if (hOwly)
								s_fnStreamSigma = (FnStreamSigmaReport)::GetProcAddress(hOwly, "owlyshield_stream_sigma_report");
						});
						if (s_fnStreamSigma)
							s_fnStreamSigma(sReport.c_str());
					}
				}
				else
				{
					openedr_static::WriteLog("sigma-scan-failed",
						"run=" + std::to_string(nRun) + " engine not usable");
				}
				::Sleep(nIntervalMs);
			}
		}).detach();
	}
	catch (...)
	{
		s_started.store(false);
	}
}

size_t startCanaryProtection()
{
	try
	{
		const size_t nCount = edr::RansomwareEngine::instance().deployDefaultCanaries();
		LOGLVL(Detailed, FMT("detnotif: Canary protection deployed " << nCount << " decoy file(s)"));
		return nCount;
	}
	catch (...)
	{
		return 0;
	}
}

size_t stopCanaryProtection()
{
	try
	{
		const size_t nRemoved = edr::RansomwareEngine::instance().cleanupCanaries();
		LOGLVL(Detailed, FMT("detnotif: Canary protection removed " << nRemoved << " decoy file(s)"));
		return nRemoved;
	}
	catch (...)
	{
		return 0;
	}
}

size_t syncCanaryProtection()
{
	try
	{
		const size_t nCount = edr::RansomwareEngine::instance().syncCanaryProfiles();
		LOGLVL(Detailed, FMT("detnotif: Canary protection synced " << nCount << " decoy file(s)"));
		return nCount;
	}
	catch (...)
	{
		return 0;
	}
}

bool reloadRansomwareConfigFromFile(const std::string& sPath,
	const std::string& sExpectedSha256)
{
	try
	{
		if (sPath.empty())
			return false;
		std::ifstream ifs(sPath, std::ios::binary);
		if (!ifs.is_open())
			return false;
		std::ostringstream oss;
		oss << ifs.rdbuf();
		const std::string sJson = oss.str();
		const bool fOk = edr::RansomwareEngine::instance().loadConfigFromJsonVerified(sJson, sExpectedSha256);
		if (fOk)
			edr::RansomwareEngine::diagnosticInstance().loadConfigFromJsonVerified(sJson, sExpectedSha256);
		return fOk;
	}
	catch (...)
	{
		return false;
	}
}

} // namespace cmd

/// @}


//

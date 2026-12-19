///
/// @file Owlyshield ransomware protection DLL integration
///

#include "pch.h"
#include "owlyshield_ransom.h"
#include <windows.h>
#include <atomic>
#include <filesystem>

namespace cmd {
namespace win {

static HMODULE g_hOwlyshieldDll = nullptr;

// True only once owlyshield_dll_start() has actually returned OWLY_OK.
// Resolving GetProcAddress is not enough: the pointers can be non-null
// while the Rust engine hasn't finished start() yet, which is exactly
// what produced "ingest called before start" in the DLL's own log.
static std::atomic<bool> g_bOwlyshieldStarted{ false };

// Locate owlyshield_ransom.dll in the real install layout: next to edrsvc.exe,
// in the edrgui/ or bin/ subfolder (where the tray UI keeps its copy), one level
// up, and the known Program Files locations. The old bare-name LoadLibrary only
// found it when the DLL happened to sit in the exe folder or on PATH, which made
// CA install / quarantine / engine init fail with the shipped layout.
static HMODULE loadOwlyshieldDll()
{
	HMODULE h = ::GetModuleHandleW(L"owlyshield_ransom.dll");
	if (h != nullptr)
		return h;

	std::error_code ec;
	wchar_t exePath[MAX_PATH] = {};
	const DWORD n = ::GetModuleFileNameW(nullptr, exePath, MAX_PATH);
	if (n > 0 && n < MAX_PATH)
	{
		const std::filesystem::path exeDir = std::filesystem::path(exePath).parent_path();
		::SetDllDirectoryW(exeDir.c_str());
		for (const auto& c : {
			exeDir / L"owlyshield_ransom.dll",
			exeDir / L"edrgui" / L"owlyshield_ransom.dll",
			exeDir / L"bin" / L"owlyshield_ransom.dll",
			exeDir.parent_path() / L"owlyshield_ransom.dll",
			exeDir.parent_path() / L"edrgui" / L"owlyshield_ransom.dll",
			exeDir.parent_path() / L"bin" / L"owlyshield_ransom.dll",
		})
		{
			if (std::filesystem::is_regular_file(c, ec) && !ec)
			{
				if (HMODULE m = ::LoadLibraryW(c.c_str()))
					return m;
			}
		}
	}
	for (const auto* fallback : {
		LR"(C:\Program Files\HydraDragonAntivirus\OpenEDR\edrgui\owlyshield_ransom.dll)",
		LR"(C:\Program Files\HydraDragonAntivirus\OpenEDR\bin\owlyshield_ransom.dll)",
		LR"(C:\Program Files\HydraDragonAntivirus\OpenEDR\owlyshield_ransom.dll)",
	})
	{
		std::filesystem::path p(fallback);
		if (std::filesystem::is_regular_file(p, ec) && !ec)
		{
			if (HMODULE m = ::LoadLibraryW(p.c_str()))
				return m;
		}
	}
	return ::LoadLibraryW(L"owlyshield_ransom.dll");
}

// Function pointers
typedef int32_t (*OwlyshieldDllStartFn)();
typedef int32_t (*OwlyshieldDllIngestFn)(const uint8_t*, uint32_t);
typedef int32_t (*OwlyshieldDllIngestOpenedrEventFn)(const uint8_t*, uint32_t);
typedef int32_t (*OwlyshieldDllIngestFirewallPackedDataFn)(const uint8_t*, uint32_t);
typedef void (*OwlyshieldDllStopFn)();

static OwlyshieldDllStartFn g_owlyshield_dll_start = nullptr;
static OwlyshieldDllIngestFn g_owlyshield_dll_ingest = nullptr;
static OwlyshieldDllIngestOpenedrEventFn g_owlyshield_dll_ingest_openedr_event = nullptr;
static OwlyshieldDllIngestFirewallPackedDataFn g_owlyshield_dll_ingest_firewall_packed_data = nullptr;
static OwlyshieldDllStopFn g_owlyshield_dll_stop = nullptr;

///
/// Signature provider handed to owlyshield_ransom.dll (its firewall asks it
/// whether the executable behind a connection is signed). Answers from the
/// fileDataProvider - the SignDataProvider verification and cache the enricher
/// uses - so the firewall no longer needs a verifier of its own.
///
/// Returns the SignStatus (0 valid, 1 invalid, 2 unsigned, 3 untrusted,
/// 4 undefined = could not be verified now). pSigner receives the signer name
/// (NUL-terminated, cut to nSignerCap), *pCatalog 1 when the file is signed
/// through a catalog rather than an embedded signature.
///
static int32_t OwlyshieldSignatureProvider(const wchar_t* pPath, wchar_t* pSigner,
	uint32_t nSignerCap, uint32_t* pCatalog)
{
	constexpr int32_t c_nUndefined = 4;
	if (pSigner != nullptr && nSignerCap != 0)
		pSigner[0] = L'\0';
	if (pCatalog != nullptr)
		*pCatalog = 0;
	if (pPath == nullptr || *pPath == L'\0')
		return c_nUndefined;
	try
	{
		Variant vSign = execCommand(queryService("fileDataProvider"), "getSignInfo",
			Dictionary({ {"path", std::wstring(pPath)} }));
		if (pSigner != nullptr && nSignerCap != 0 && vSign.has("vendor"))
		{
			std::wstring sVendor = vSign["vendor"];
			size_t nLen = (std::min)(sVendor.size(), size_t(nSignerCap - 1));
			wmemcpy(pSigner, sVendor.data(), nLen);
			pSigner[nLen] = L'\0';
		}
		if (pCatalog != nullptr && vSign.has("catFilePath"))
			*pCatalog = 1;
		return static_cast<int32_t>(static_cast<int64_t>(vSign.get("status", c_nUndefined)));
	}
	catch (...)
	{
		return c_nUndefined;
	}
}

///
/// Load owlyshield_ransom.dll and initialize function pointers
///
bool InitOwlyshield()
{
	if (g_hOwlyshieldDll != nullptr)
		return true; // Already loaded

	// Load the DLL from the install layout next to edrsvc.exe / edrgui / bin
	g_hOwlyshieldDll = loadOwlyshieldDll();
	if (g_hOwlyshieldDll == nullptr)
	{
		LOGLVL(Debug, "Failed to load owlyshield_ransom.dll (error: " << ::GetLastError() << ")");
		return false;
	}

	// Get function pointers
	g_owlyshield_dll_start = (OwlyshieldDllStartFn)::GetProcAddress(g_hOwlyshieldDll, "owlyshield_dll_start");
	g_owlyshield_dll_ingest = (OwlyshieldDllIngestFn)::GetProcAddress(g_hOwlyshieldDll, "owlyshield_dll_ingest");
	g_owlyshield_dll_ingest_openedr_event = (OwlyshieldDllIngestOpenedrEventFn)::GetProcAddress(g_hOwlyshieldDll, "owlyshield_dll_ingest_openedr_event");
	g_owlyshield_dll_ingest_firewall_packed_data = (OwlyshieldDllIngestFirewallPackedDataFn)::GetProcAddress(g_hOwlyshieldDll, "owlyshield_dll_ingest_firewall_packed_data");
	g_owlyshield_dll_stop = (OwlyshieldDllStopFn)::GetProcAddress(g_hOwlyshieldDll, "owlyshield_dll_stop");

	if (g_owlyshield_dll_start == nullptr || 
	    g_owlyshield_dll_ingest == nullptr || 
	    g_owlyshield_dll_ingest_openedr_event == nullptr ||
	    g_owlyshield_dll_ingest_firewall_packed_data == nullptr ||
	    g_owlyshield_dll_stop == nullptr)
	{
		LOGLVL(Debug, "Failed to get Owlyshield DLL function addresses");
		::FreeLibrary(g_hOwlyshieldDll);
		g_hOwlyshieldDll = nullptr;
		return false;
	}

	// The firewall's signature checks: registered before start so its first
	// connection already has them.
	typedef int32_t (*OwlyshieldSignatureProviderFn)(const wchar_t*, wchar_t*, uint32_t, uint32_t*);
	typedef void (*OwlyshieldSetSignatureProviderFn)(OwlyshieldSignatureProviderFn);
	if (auto fnSetSigProvider = (OwlyshieldSetSignatureProviderFn)::GetProcAddress(
			g_hOwlyshieldDll, "owlyshield_set_signature_provider"))
		fnSetSigProvider(&OwlyshieldSignatureProvider);
	else
		LOGLVL(Critical, "owlyshield_ransom.dll has no owlyshield_set_signature_provider: firewall sees every app as unverified");

	// Start the Owlyshield engine. Only flip g_bOwlyshieldStarted AFTER this
	// returns OK — until then, ingest calls must be rejected on the C++ side
	// even though the function pointers are already non-null.
	int32_t result = g_owlyshield_dll_start();
	if (result != OWLY_OK)
	{
		LOGLVL(Debug, "owlyshield_dll_start failed with code: " << result);
		::FreeLibrary(g_hOwlyshieldDll);
		g_hOwlyshieldDll = nullptr;
		g_owlyshield_dll_start = nullptr;
		g_owlyshield_dll_ingest = nullptr;
		g_owlyshield_dll_ingest_openedr_event = nullptr;
		g_owlyshield_dll_ingest_firewall_packed_data = nullptr;
		g_owlyshield_dll_stop = nullptr;
		return false;
	}

	g_bOwlyshieldStarted.store(true, std::memory_order_release);

	LOGLVL(Debug, "Owlyshield ransomware protection initialized successfully");
	return true;
}

///
/// Ingest event data into Owlyshield for analysis
///
bool OwlyshieldIngest(const uint8_t* data, uint32_t len)
{
	if (!g_bOwlyshieldStarted.load(std::memory_order_acquire) || g_owlyshield_dll_ingest == nullptr)
		return false;

	int32_t result = g_owlyshield_dll_ingest(data, len);
	return (result == OWLY_OK);
}

///
/// Ingest an OpenEDR enriched event (single-line JSON) over the in-process FFI channel.
///
bool OwlyshieldIngestOpenedrEvent(const std::string& sPayload)
{
	if (sPayload.empty())
		return false;

	if (!g_bOwlyshieldStarted.load(std::memory_order_acquire) || g_owlyshield_dll_ingest_openedr_event == nullptr)
		return false;

	int32_t result = g_owlyshield_dll_ingest_openedr_event(
		reinterpret_cast<const uint8_t*>(sPayload.data()),
		static_cast<uint32_t>(sPayload.size()));
	return (result == OWLY_OK);
}

///
/// Ingest firewall FULL_PACKET packed data (single-line JSON) over the in-process FFI channel.
///
bool OwlyshieldIngestFirewallPackedData(const std::string& sPayload)
{
	if (sPayload.empty())
		return false;

	if (!g_bOwlyshieldStarted.load(std::memory_order_acquire) || g_owlyshield_dll_ingest_firewall_packed_data == nullptr)
		return false;

	int32_t result = g_owlyshield_dll_ingest_firewall_packed_data(
		reinterpret_cast<const uint8_t*>(sPayload.data()),
		static_cast<uint32_t>(sPayload.size()));
	return (result == OWLY_OK);
}

///
/// Install the HydraDragon firewall CA into the Windows ROOT trust store.
///
/// Driver-independent: generates (or reuses) the persisted CA and installs the
/// certificate. Uses a private DLL handle so it does not interfere with the
/// engine state used by InitOwlyshield()/ShutdownOwlyshield().
///
bool OwlyshieldInstallCa()
{
	typedef int32_t (*OwlyshieldDllInstallCaFn)();

	HMODULE hDll = loadOwlyshieldDll();
	if (hDll == nullptr)
	{
		LOGLVL(Debug, "Failed to load owlyshield_ransom.dll for CA install (error: " << ::GetLastError() << ")");
		return false;
	}

	auto fnInstallCa = (OwlyshieldDllInstallCaFn)::GetProcAddress(hDll, "owlyshield_dll_install_ca");
	if (fnInstallCa == nullptr)
	{
		LOGLVL(Debug, "Failed to get owlyshield_dll_install_ca address");
		::FreeLibrary(hDll);
		return false;
	}

	int32_t result = fnInstallCa();
	::FreeLibrary(hDll);

	if (result != OWLY_OK)
	{
		LOGLVL(Debug, "owlyshield_dll_install_ca failed with code: " << result);
		return false;
	}

	LOGLVL(Debug, "HydraDragon firewall CA installed into Windows trust store");
	return true;
}

///
/// Quarantine a file into an encrypted .hqf container and remove the original.
///
/// Driver-independent: uses a private DLL handle so it does not interfere with
/// the engine state used by InitOwlyshield()/ShutdownOwlyshield().
///
bool OwlyshieldQuarantineFile(const std::wstring& filePath, const std::string& reason)
{
	typedef int32_t (*OwlyshieldDllQuarantineWithReasonFn)(const uint8_t*, uint32_t, const uint8_t*, uint32_t);
	typedef int32_t (*OwlyshieldDllQuarantineFileFn)(const uint8_t*, uint32_t);

	if (filePath.empty())
	{
		LOGLVL(Debug, "OwlyshieldQuarantineFile: empty path");
		return false;
	}

	// Convert wide path to UTF-8 for the Rust FFI.
	std::string sUtf8 = string::convertWCharToUtf8(filePath);
	if (sUtf8.empty())
	{
		LOGLVL(Debug, "OwlyshieldQuarantineFile: failed to convert path to UTF-8");
		return false;
	}

	const std::string sReason = reason.empty() ? "OpenEDR Network Threat" : reason;

	HMODULE hDll = loadOwlyshieldDll();
	if (hDll == nullptr)
	{
		LOGLVL(Debug, "Failed to load owlyshield_ransom.dll for quarantine (error: " << ::GetLastError() << ")");
		return false;
	}

	int32_t result = -1;
	auto fnQuarantineWithReason = (OwlyshieldDllQuarantineWithReasonFn)::GetProcAddress(
		hDll, "owlyshield_dll_quarantine_file_with_reason");
	if (fnQuarantineWithReason != nullptr)
	{
		result = fnQuarantineWithReason(
			reinterpret_cast<const uint8_t*>(sUtf8.data()),
			static_cast<uint32_t>(sUtf8.size()),
			reinterpret_cast<const uint8_t*>(sReason.data()),
			static_cast<uint32_t>(sReason.size()));
	}
	else
	{
		auto fnQuarantine = (OwlyshieldDllQuarantineFileFn)::GetProcAddress(hDll, "owlyshield_dll_quarantine_file");
		if (fnQuarantine == nullptr)
		{
			LOGLVL(Debug, "Failed to get owlyshield_dll_quarantine_file address");
			::FreeLibrary(hDll);
			return false;
		}

		result = fnQuarantine(
			reinterpret_cast<const uint8_t*>(sUtf8.data()),
			static_cast<uint32_t>(sUtf8.size()));
	}
	::FreeLibrary(hDll);

	if (result != OWLY_OK)
	{
		LOGLVL(Debug, "owlyshield_dll_quarantine_file failed with code: " << result);
		return false;
	}

	LOGLVL(Debug, "File quarantined into encrypted container");
	return true;
}

///
/// Shutdown Owlyshield and unload the DLL
///
void ShutdownOwlyshield()
{
	if (g_hOwlyshieldDll != nullptr)
	{
		// Flip the flag first so any in-flight ingest call from another
		// thread bails out instead of racing with FreeLibrary().
		g_bOwlyshieldStarted.store(false, std::memory_order_release);

		if (g_owlyshield_dll_stop != nullptr)
		{
			g_owlyshield_dll_stop();
			LOGLVL(Debug, "Owlyshield engine stopped");
		}

		::FreeLibrary(g_hOwlyshieldDll);
		g_hOwlyshieldDll = nullptr;
		g_owlyshield_dll_start = nullptr;
		g_owlyshield_dll_ingest = nullptr;
		g_owlyshield_dll_ingest_openedr_event = nullptr;
		g_owlyshield_dll_ingest_firewall_packed_data = nullptr;
		g_owlyshield_dll_stop = nullptr;
	}
}

///
/// Stop/pause antivirus protection state via DLL FFI call
///
bool OwlyshieldStopProtection()
{
	typedef int32_t (*OwlyshieldDllStopProtectionFn)();

	HMODULE hDll = g_hOwlyshieldDll != nullptr ? g_hOwlyshieldDll : ::GetModuleHandleW(L"owlyshield_ransom.dll");
	if (hDll == nullptr) return false;

	auto fnStop = (OwlyshieldDllStopProtectionFn)::GetProcAddress(hDll, "owlyshield_dll_stop_protection");
	if (fnStop == nullptr) return false;

	return (fnStop() == OWLY_OK);
}

///
/// Start/resume antivirus protection state via DLL FFI call
///
bool OwlyshieldStartProtection()
{
	typedef int32_t (*OwlyshieldDllStartProtectionFn)();

	HMODULE hDll = g_hOwlyshieldDll != nullptr ? g_hOwlyshieldDll : ::GetModuleHandleW(L"owlyshield_ransom.dll");
	if (hDll == nullptr) return false;

	auto fnStart = (OwlyshieldDllStartProtectionFn)::GetProcAddress(hDll, "owlyshield_dll_start_protection");
	if (fnStart == nullptr) return false;

	return (fnStart() == OWLY_OK);
}

///
/// Returns true if antivirus protection is currently stopped/paused
///
bool OwlyshieldIsProtectionStopped()
{
	typedef int32_t (*OwlyshieldDllIsProtectionStoppedFn)();

	HMODULE hDll = g_hOwlyshieldDll != nullptr ? g_hOwlyshieldDll : ::GetModuleHandleW(L"owlyshield_ransom.dll");
	if (hDll == nullptr) return false;

	auto fnIsStopped = (OwlyshieldDllIsProtectionStoppedFn)::GetProcAddress(hDll, "owlyshield_dll_is_protection_stopped");
	if (fnIsStopped == nullptr) return false;

	return (fnIsStopped() == 1);
}

} // namespace win
} // namespace cmd

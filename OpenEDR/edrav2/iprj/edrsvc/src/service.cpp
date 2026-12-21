//
// edrav2.edrsvc project
//
// Autor: Denis Bogdanov (11.01.2019)
// Reviewer: Yury Podpruzhnikov (11.02.2019)
//
///
/// @file Windows service class implementation
///
/// @addtogroup application Application
/// @{

#include "pch.h"
#include "service.h"
#include <atomic>

namespace cmd {
namespace win {

// Set component for logging
#undef CMD_COMPONENT
#define CMD_COMPONENT "winsvc"

void emitViruskovAgentSysop(const char* szEventType, const std::string& sMessage,
	const std::string& sDetailsJson, bool fSyncFlush)
{
	if (!szEventType || !*szEventType)
		return;
	try
	{
		typedef int32_t(*EmitSysopFn)(
			const uint8_t* eventType, uint32_t eventTypeLen,
			const uint8_t* message, uint32_t messageLen,
			const uint8_t* detailsJson, uint32_t detailsJsonLen,
			uint32_t syncFlush);
		static std::atomic<EmitSysopFn> s_fnEmit{ nullptr };
		auto fn = s_fnEmit.load(std::memory_order_acquire);
		if (!fn)
		{
			HMODULE hDll = nullptr;
			if (!::GetModuleHandleExW(0, L"owlyshield_ransom.dll", &hDll))
				hDll = ::LoadLibraryW(L"owlyshield_ransom.dll");
			if (!hDll)
			{
				wchar_t szSelf[MAX_PATH] = {};
				if (::GetModuleFileNameW(NULL, szSelf, MAX_PATH) > 0)
				{
					auto sibling = std::filesystem::path(szSelf).parent_path() / L"owlyshield_ransom.dll";
					hDll = ::LoadLibraryW(sibling.c_str());
				}
			}
			if (!hDll)
				hDll = ::LoadLibraryW(L"C:\\Program Files\\HydraDragonAntivirus\\OpenEDR\\owlyshield_ransom.dll");
			if (hDll)
			{
				fn = reinterpret_cast<EmitSysopFn>(
					::GetProcAddress(hDll, "owlyshield_telemetry_emit_sysop"));
				if (fn)
				{
					// Pin the module so FreeLibrary() in other components cannot unload it
					// while s_fnEmit caches this function pointer.
					HMODULE hPinned = nullptr;
					if (::GetModuleHandleExW(
							GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
							reinterpret_cast<LPCWSTR>(fn), &hPinned))
					{
						s_fnEmit.store(fn, std::memory_order_release);
					}
				}
			}
		}
		if (!fn)
			return;
		const std::string sEventType(szEventType);
		const std::string& sDetails = sDetailsJson.empty() ? std::string("{}") : sDetailsJson;
		fn(
			reinterpret_cast<const uint8_t*>(sEventType.data()), static_cast<uint32_t>(sEventType.size()),
			reinterpret_cast<const uint8_t*>(sMessage.data()), static_cast<uint32_t>(sMessage.size()),
			reinterpret_cast<const uint8_t*>(sDetails.data()), static_cast<uint32_t>(sDetails.size()),
			fSyncFlush ? 1u : 0u);
	}
	catch (...) {}
}

//
// Constructor
//
WinService::WinService()
{
	m_svcStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
	m_svcStatus.dwControlsAccepted = SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE;
	setAllowUnload(c_fDefaultAllowUnload);
}

//
// Destructor
//
WinService::~WinService()
{
}

//
//
//
void WinService::launchEdrGui()
{
	std::string sMode = getCatalogData("app.mode", std::string());
	if (sMode == "uninstall" || sMode == "install" || sMode == "stop" || sMode == "unprot")
		return;

	try
	{
		wchar_t szPath[MAX_PATH] = { 0 };
		if (::GetModuleFileNameW(NULL, szPath, MAX_PATH) == 0)
			return;

		std::filesystem::path uiPath =
			std::filesystem::path(szPath).parent_path() / "edrgui.exe";

		if (!std::filesystem::exists(uiPath))
		{
			LOGWRN("edrgui not found at path: " << uiPath.string());
			return;
		}

		LOGINF("Attempting to launch edrgui in active user session: " << uiPath.string());
		sys::launchAsInteractiveUser(uiPath, L"");
		LOGINF("edrgui launched successfully");
	}
	catch (const std::exception& ex)
	{
		LOGWRN("Failed to launch edrgui: " << ex.what());
	}
	catch (...)
	{
		LOGWRN("Unknown error while launching edrgui");
	}
}

//
//
//
void WinService::reportStatus(DWORD dwState, DWORD dwWaitHint, ErrorCode errCode)
{
	if (m_ssHandle == NULL) return;
	if (dwState == c_nServicePreviousState ||
		dwState == m_svcStatus.dwCurrentState)
	{
		// We just update status
		if (dwState == SERVICE_START_PENDING ||
			dwState == SERVICE_STOP_PENDING ||
			dwState == SERVICE_PAUSE_PENDING ||
			dwState == SERVICE_CONTINUE_PENDING)
			m_svcStatus.dwCheckPoint++;
	}
	else
	{
		// We set a new status
		m_svcStatus.dwCurrentState = dwState;
		m_svcStatus.dwCheckPoint = 0;
		m_svcStatus.dwWin32ExitCode = NO_ERROR;
		m_svcStatus.dwServiceSpecificExitCode = 0;
		m_svcStatus.dwWaitHint = 0;
	}

	if (isError(errCode))
	{
		m_svcStatus.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
		m_svcStatus.dwServiceSpecificExitCode = DWORD(errCode);
	}

	if (dwWaitHint != -1)
		m_svcStatus.dwWaitHint = dwWaitHint;
	
	if (!::SetServiceStatus(m_ssHandle, &m_svcStatus))
		error::win::WinApiError(SL, "Can't set service state").log();

	if (dwState == SERVICE_STOPPED)
		m_ssHandle = nullptr;
}

//
//
//
void WinService::allowUnload(bool fAllow)
{
	if (fAllow == m_fAllowUnload)
		return;
	setAllowUnload(fAllow);

	if (m_ssHandle == NULL)
		error::RuntimeError(SL, "Invalid service state").throwException();

	if (!::SetServiceStatus(m_ssHandle, &m_svcStatus))
		error::win::WinApiError(SL, "Can't set service state").throwException();
}

//
// Service main function is called by Windows Service Manager
//
void WINAPI WinService::runService(DWORD dwArgc, PTSTR* pszArgv)
{
	UNREFERENCED_PARAMETER(dwArgc);
	UNREFERENCED_PARAMETER(pszArgv);

	auto vApp = getCatalogData("objects.application", nullptr);
	auto pSvcApp = queryInterface<WinService>(vApp);
	if (!pSvcApp)
		error::RuntimeError(SL, "Can't access to the application instance").throwException();
	std::scoped_lock lock(pSvcApp->getLock());

	try
	{
		pSvcApp->runService(false);
	}
	catch (error::Exception& ex)
	{
		if (pSvcApp)
			pSvcApp->m_pCurrException = std::current_exception();
		emitViruskovAgentSysop("AGENT_ERROR",
			std::string("Unhandled exception in service thread: ") + ex.what(),
			"{\"phase\":\"runService\"}", true);
		ex.log(SL, "Unhandled exception in the service thread");
	}
	catch (...)
	{
		auto sExStr = "Unhandled exception in the service thread";
		if (pSvcApp)
			pSvcApp->m_pCurrException = 
				std::make_exception_ptr(error::RuntimeError(SL, sExStr));
		emitViruskovAgentSysop("AGENT_ERROR", sExStr, "{\"phase\":\"runService\"}", true);
		error::RuntimeError(SL, sExStr).log();
	}
}

//
// Service control handler. It is called by Windows Service Manager
//
ULONG WINAPI WinService::controlService(ULONG dwControl, ULONG dwEventType,
	PVOID pvEventData, PVOID pvContext)
{
	LOGLVL(Detailed, "Service received request (" <<
		"dwControl=" << std::hex << dwControl <<
		", dwEventType=" << std::hex << dwEventType << ")");

	WinService* pThis = (WinService*)pvContext;
	if (!pThis) return NO_ERROR;

	switch (dwControl)
	{
		case SERVICE_CONTROL_SHUTDOWN:
		case SERVICE_CONTROL_STOP:
		{	
			pThis->reportStatus(SERVICE_STOP_PENDING);
			pThis->shutdown();
			return NO_ERROR;
		}
		case SERVICE_CONTROL_INTERROGATE:
		{
			pThis->reportStatus();
			return NO_ERROR;
		}
		case SERVICE_CONTROL_SESSIONCHANGE:
		{
			DWORD dwSessionId = pvEventData ? reinterpret_cast<const WTSSESSION_NOTIFICATION*>(pvEventData)->dwSessionId : 0;
			if (dwEventType == WTS_SESSION_LOGON)
			{
				emitViruskovAgentSysop(
					"ACCOUNT_LOGIN",
					FMT("Interactive WTS session logon (sessionId=" << dwSessionId << ")"),
					FMT("{\"session_id\":" << dwSessionId << ",\"wts_event\":" << dwEventType << ",\"source\":\"edrsvc_sessionchange\"}"),
					false);
			}
			else if (dwEventType == WTS_SESSION_LOGOFF)
			{
				emitViruskovAgentSysop(
					"ACCOUNT_LOGOFF",
					FMT("Interactive WTS session logoff (sessionId=" << dwSessionId << ")"),
					FMT("{\"session_id\":" << dwSessionId << ",\"wts_event\":" << dwEventType << ",\"source\":\"edrsvc_sessionchange\"}"),
					false);
			}
			if (dwEventType == WTS_SESSION_LOGON || dwEventType == WTS_CONSOLE_CONNECT)
			{
				LOGINF("Interactive session change detected (" << std::hex << dwEventType << "), launching edrgui");
				pThis->launchEdrGui();
			}
			return NO_ERROR;
		}
	}

	return ERROR_CALL_NOT_IMPLEMENTED;
}

//
//
//
void WinService::initEnvironment(bool fUseCommonData)
{
	std::string sInstallationId = FMT("45CC556C-A03B-42FF-A2FE-" << std::setw(12) <<
		std::setfill('0') << CMD_VERSION_BUILD);
	putCatalogData("app.installationId", sInstallationId);

	return Application::initEnvironment(true);
}

//
//
//
void WinService::doSelfcheck()
{
	Application::doSelfcheck();
	
	//
	// Restore config credential info
	//

	// Restore specified machine id
	std::string sMachineId = getCatalogData("app.config.extern.endpoint.license.machineId", "");
	if (sMachineId.empty())
	{
		std::string sSavedMachineId = loadServiceData("machineId", "");
		if (!sSavedMachineId.empty())
			putCatalogData("app.config.extern.endpoint.license.machineId", sSavedMachineId);
	}

	// Restore directly specified customerId/endpointId
	std::string sCurrCustomerId = getCatalogData("app.config.extern.endpoint.license.customerId", "");
	std::string sCurrEndpointId = getCatalogData("app.config.extern.endpoint.license.endpointId", "");
	if (!sCurrCustomerId.empty() && !sCurrEndpointId.empty())
		return;

	putCatalogData("app.config.extern.endpoint.license.customerId", "");
	putCatalogData("app.config.extern.endpoint.license.endpointId", "");

	std::string sSavedCustomerId = loadServiceData("customerId", "");
	std::string sSavedEndpointId = loadServiceData("endpointId", ""); 
	std::string sSavedClientId = loadServiceData("clientId", "");
	if (!sSavedEndpointId.empty())
	{
		if (!sSavedCustomerId.empty())
		{
			putCatalogData("app.config.extern.endpoint.license.customerId", sSavedCustomerId);
			putCatalogData("app.config.extern.endpoint.license.endpointId", sSavedEndpointId);
			return;
		}
		else if (!sSavedClientId.empty())
		{
			putCatalogData("app.config.extern.endpoint.license.clientId", sSavedClientId);
			putCatalogData("app.config.extern.endpoint.license.endpointId", sSavedEndpointId);
			return;
		}	
	}

	// Restore using token
	std::string sCurrToken = getCatalogData("app.config.extern.endpoint.license.token", "");
	if (sCurrToken.empty())
	{
		std::string sSavedToken = loadServiceData("token", "");
		if (!sSavedToken.empty())
		{
			putCatalogData("app.config.extern.endpoint.license.token", sSavedToken);
			return;
		}
	}

	// Restore using legacyCustomerId
	std::string sCurrLegacyCustomerId = getCatalogData("app.config.extern.endpoint.license.legacyCustomerId", "");
	if (sCurrLegacyCustomerId.empty())
	{
		std::string sSavedLegacyCustomerId = loadServiceData("legacyCustomerId", "");
		if (!sSavedLegacyCustomerId.empty())
			putCatalogData("app.config.extern.endpoint.license.legacyCustomerId", sSavedLegacyCustomerId);
	}
}

//
//
//
ErrorCode WinService::process()
{
	if (!getCatalogData("app.config.isService", false))
	{
		LOGINF("Service is being started as an Application");
		return runService(true);
	}

	// Set unloading state
	// If value in config is null or absent, use default
	Variant vAllowUnload = getCatalogData("app.config.state.service.allowUnload", Variant());
	if (!vAllowUnload.isNull())
		setAllowUnload(vAllowUnload);

	LOGINF("Service is being started as a Service");
	wchar_t sName[std::size(c_sServiceName)];
	wcscpy_s(sName, c_sServiceName);
	SERVICE_TABLE_ENTRY ServiceTable[] =
	{
		{sName, runService},
		{NULL, NULL}   // End of list
	};

	if (!::StartServiceCtrlDispatcher(ServiceTable))
		error::win::WinApiError(SL, "Can't start service dispatcher").throwException();

	LOGINF("Service thread is finished");

	std::scoped_lock lock(m_mtxServiceProc);
	if (m_pCurrException)
		std::rethrow_exception(m_pCurrException);

	return ErrorCode::OK;
}

//
// Start service 
//
ErrorCode WinService::runService(bool fAppMode)
{
	LOGINF("Service is started");

	// Register service handler proc
	if (!fAppMode)
	{
		m_ssHandle = RegisterServiceCtrlHandlerEx(c_sServiceName, controlService, this);
		if (m_ssHandle == NULL)
			error::win::WinApiError(SL, "Can't register service handler").throwException();
	}

	// Perform advanced startup operations
	reportStatus(SERVICE_START_PENDING, 2000);
	ErrorCode ec = ErrorCode::NoAction;
	if (doStartup())
	{
		ec = ErrorCode::OK;
		// Run working mode handler
		if (!needShutdown())
		{
			reportStatus(SERVICE_RUNNING);
			emitViruskovAgentSysop("AGENT_START", "edrsvc Windows service running",
				"{\"phase\":\"service_running\"}", false);
			launchEdrGui();
			ec = runMode();
		}
	}

	// Runs the mode handler
	LOGINF("Service is being stopped");
	return doShutdown(ec);
}

//
//
//
ErrorCode WinService::doShutdown(ErrorCode errCode)
{
	emitViruskovAgentSysop("AGENT_STOP", "edrsvc Windows service stopping",
		"{\"phase\":\"service_shutdown\"}", true);
	(void)cmd::stopCanaryProtection();
	reportStatus(SERVICE_STOP_PENDING, 10000);
	ErrorCode ec = Application::doShutdown(errCode);
	reportStatus(SERVICE_STOPPED, 0, errCode);
	LOGINF("Service is stopped");
	m_ssHandle = NULL;
	return ec;
}

//
//
//
Variant WinService::install(Variant vParams)
{
	bool fReinstall = execCommand(Dictionary({
		{"processor", Dictionary({{"clsid", CLSID_WinServiceController}}) },
		{"command", "isExist"},
		{"params", Dictionary({
			{"name", c_sServiceName},
		})},
	}));

	if (fReinstall)
	{
		(void)execCommand(createObject(CLSID_WinServiceController), "stop",
			Dictionary({ { "name", c_sServiceName } }));
	}

	std::string sCmdLine(getCatalogData("app.imageFile"));
	if (vParams.has("params"))
		sCmdLine += " " + std::string(vParams.get("params", ""));
	
	std::string sStartMode = vParams.get("startMode", "off");
	Size nStartMode = (sStartMode == "auto") ? SERVICE_AUTO_START :
		((sStartMode == "manual") ? SERVICE_DEMAND_START : SERVICE_DISABLED);

	Variant vInstallRes = execCommand(createObject(CLSID_WinServiceController), "create",
		Dictionary({
			{ "name", c_sServiceName },
			{ "path", sCmdLine },
			{ "type", SERVICE_WIN32_OWN_PROCESS },
			{ "startMode", nStartMode},
			{ "errorControl", vParams.get("errorControl", SERVICE_ERROR_NORMAL) },  
			{ "description", "Protects system against malicious activity and data leaks" },
			{ "displayName", "Comodo EDR Service" },
			{ "restartIfCrash", Dictionary() },
			{ "reinstall", fReinstall}
		})
	);
	emitViruskovAgentSysop("AGENT_INSTALL", "edrsvc Windows service installed",
		"{\"phase\":\"service_install\"}", true);
	return vInstallRes;
}

Variant WinService::uninstall(Variant vParams)
{
	emitViruskovAgentSysop("AGENT_UNINSTALL", "edrsvc Windows service uninstall requested",
		"{\"phase\":\"service_uninstall\"}", true);

	// 1. Run elam_installer.exe --uninstall to unprotect PPL, stop, and delete all Sanctum/ELAM services
	try
	{
		std::filesystem::path elamInstallerPath = getCatalogData("app.dataPath").convertToPath() / "Sanctum" / "elam_installer.exe";
		if (!std::filesystem::exists(elamInstallerPath))
		{
			elamInstallerPath = std::filesystem::path("C:\\Program Files\\HydraDragonAntivirus\\OpenEDR\\Sanctum\\elam_installer.exe");
		}
		if (!std::filesystem::exists(elamInstallerPath))
		{
			elamInstallerPath = std::filesystem::path("C:\\Program Files\\HydraDragonAntivirus\\hydradragon\\Sanctum\\elam_installer.exe");
		}
		if (std::filesystem::exists(elamInstallerPath))
		{
			std::string cmd = "\"" + elamInstallerPath.string() + "\" --uninstall";
			::system(cmd.c_str());
		}
		// Mark the MBRFilter kernel driver for deletion (do not use sc stop to avoid crashing)
		::system("sc delete MBRFilter");
	}
	catch (...) {}

	// 2. Clean up edrsvc
	auto vResult = execCommand(createObject(CLSID_WinServiceController), "isExist",
		Dictionary({ { "name", c_sServiceName } }));

	if (!vResult) return false;

	try
	{
		(void)execCommand(createObject(CLSID_WinServiceController), "stop",
			Dictionary({ { "name", c_sServiceName } }));
	}
	catch (error::Exception& ex)
	{
		ex.log(SL, "Can't stop service <edrsvc> before uninstall, trying uninstall without stopping");
	}
	catch (...)
	{
		error::RuntimeError(SL, "Unhandled exception in stopping service <edrsvc>, trying uninstall without stopping").log();
	}

	// Show warning to the user
	::MessageBoxA(NULL, 
		"A full restart is required to reinstall or fully uninstall OpenEDR components.", 
		"HydraDragon Antivirus", 
		MB_OK | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND);

	return execCommand(createObject(CLSID_WinServiceController), "delete",
		Dictionary({ { "name", c_sServiceName } }));
}

//
//
//
Variant WinService::update(Variant vParams)
{
	std::string sVersion = vParams.get("version", getCatalogData("app.update.version", "0.0.0.0"));
	std::string sUrl = vParams.get("url", getCatalogData("app.update.url", ""));
	if (sVersion.empty() || sUrl.empty())
	{
		LOGLVL(Detailed, "No updates were found");
		return false;
	}

	std::string sFileName = "edragent-" + sVersion + ".msi";
	std::filesystem::path updatePath = getCatalogData("app.dataPath").convertToPath() / "updates";
	std::filesystem::path filePath = updatePath / sFileName;

	//net::HttpClient hc("", Dictionary({ {"maxResponseSize", 50 * 1024 * 1024} }));
	//LOGLVL(Detailed, "Checking metadata of update file <" << sUrl << ">");
	//auto vFileData = hc.head(sUrl);
	//io::IoSize nFileSize = vFileData.get("contentLength", 0);

	std::string sChecksum = vParams.get("checksum", getCatalogData("app.update.checksum", ""));
	bool fSkipChecksumCheck = sChecksum.empty();

	LOGLVL(Detailed, "Looking for update file for version <" << sVersion << ">");

	bool fUpdateFileReady = false;
	if (std::filesystem::exists(filePath))
	{
		if (fSkipChecksumCheck)
			fUpdateFileReady = true;
		else
		{
			// Check the checksum of existing file
			auto pStream = queryInterface<io::IRawReadableStream>(io::createFileStream(filePath, io::FileMode::Read));
			auto hash = crypt::md5::getHash(pStream);
			auto sNewChecksum = string::convertToHex(std::begin(hash.byte), std::end(hash.byte));
			fUpdateFileReady = (sNewChecksum == string::convertToLower((std::string_view)sChecksum));
		}
	}

	if (!fUpdateFileReady)
	{
		// Clean cache
		if (std::filesystem::exists(updatePath))
		{
			LOGLVL(Detailed, "Cleaning update cache <" << updatePath << ">");
			std::error_code ec;
			auto nDeleted = std::filesystem::remove_all(updatePath, ec);
			LOGLVL(Detailed, "Deleted <" << nDeleted - 1 << "> cached files");
		}

		// Download data
		{
			LOGLVL(Detailed, "Downloading update file <" << sUrl << ">");
			auto pStream = queryInterface<io::IWritableStream>(io::createFileStream(filePath,
				io::FileMode::Read | io::FileMode::Write | io::FileMode::Truncate | io::FileMode::CreatePath));
			net::HttpClient hc("", Dictionary({ {"maxResponseSize", 50 * 1024 * 1024} }));
			(void)hc.get(sUrl, pStream);
		}

		//io::IoSize nNewSize = std::filesystem::file_size(filePath);
		//if (nNewSize != nFileSize)
		//	error::InvalidFormat(SL, FMT("Invalid size of update file <" <<
		//		nNewSize << " != " << nFileSize << ">")).throwException();

		if (!fSkipChecksumCheck)
		{
			// Check the checksum of downloaded file
			auto pStream = queryInterface<io::IRawReadableStream>(io::createFileStream(filePath, io::FileMode::Read));
			auto hash = crypt::md5::getHash(pStream);
			auto sNewChecksum = string::convertToHex(std::begin(hash.byte), std::end(hash.byte));
			if (sNewChecksum != string::convertToLower((std::string_view)sChecksum))
				error::InvalidFormat(SL, FMT("Wrong file checksum <" <<
					sNewChecksum << " != " << sChecksum << ">")).throwException();
		}
	}

	// Run installation in update mode
	// msiexec /q /i update.msi UPDATE=1
	std::wstring sParams = L"/q /i " + filePath.wstring();
	sParams += L" UPDATE=1";
	LOGLVL(Detailed, "Executing installer <" << string::convertWCharToUtf8(sParams) << ">");
	auto ec = sys::executeApplication("msiexec", sParams, false, 0);

	return true;
}

//
//
//
Variant WinService::stopService()
{
	

	// Check that service is run and try simply to send "stop"
	CMD_TRY
	{
		return execCommand(createObject(CLSID_WinServiceController), "stop",
			Dictionary({ { "name", c_sServiceName } }));
	}
	CMD_PREPARE_CATCH
	catch (error::win::WinApiError& ex)
	{
		// Skip exception caused by self protection
		if (ex.getWinErrorCode() != ERROR_INVALID_SERVICE_CONTROL)
			throw;
	}

	// Send shutdown command
	auto pServiceRpcClient = queryInterface<ICommandProcessor>(getCatalogData("objects.svcControlRpcClient"));
	(void)execCommand(pServiceRpcClient, "shutdown");
	// Wait Stopped state
	(void)execCommand(createObject(CLSID_WinServiceController), "waitState",
		Dictionary({ { "name", c_sServiceName }, { "state", SERVICE_STOPPED} }));
	return true;
}

//
//
//
void WinService::saveServiceData(const std::string& sName, Variant vData) const
{
	sys::win::WriteRegistryValue(HKEY_LOCAL_MACHINE, L"Software\\ComodoEdrAgent",
		std::wstring(sName.begin(), sName.end()), vData);

}

void cmd::win::WinService::runInstance(const std::wstring& args)
{
	(void)cmd::win::startElevatedInstanceWithParams(args);
}

//
//
//
std::optional<Variant> WinService::loadServiceData(const std::string& sName) const
{
	try
	{
		return sys::win::ReadRegistryValue(HKEY_LOCAL_MACHINE,
			std::wstring(L"Software\\ComodoEdrAgent"), std::wstring(sName.begin(), sName.end()));
	}
	catch (...)
	{
		return std::nullopt;
	}
}

//
//
//
Variant WinService::loadServiceData(const std::string& sName, Variant vDefault) const
{
	try
	{
		return sys::win::ReadRegistryValue(HKEY_LOCAL_MACHINE,
			std::wstring(L"Software\\ComodoEdrAgent"), std::wstring(sName.begin(), sName.end()));
	}
	catch (...)
	{
		return vDefault;
	}
}

///
/// @copydoc Application::execute() 
///
/// #### Supported commands
///
Variant WinService::execute(Variant vCommand, Variant vParams)
{
	TRACE_BEGIN;
	
	LOGLVL(Debug, "Process command <" << vCommand << ">");
	if (!vParams.isEmpty())
		LOGLVL(Trace, "Command parameters:\n" << vParams);

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### install()
	/// Installs service to the system
	///   * errorControl [in, opt] - error control mode (default: SERVICE_ERROR_NORMAL)
	///   * startMode [string,opt] - the following string modes are supported:
	///	    * "manual" - manual start
	///     * "auto" - automatic start (at OS start)
	///     * "off" - disable start
	///	  * params  [in, opt] - command line parameters for service
	///
	if (vCommand == "install")
		return install(vParams);

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### isInstalled()
	/// Checks if the service is installed. Returns true if yes.
	///
	else if (vCommand == "isInstalled")
	{
		return execCommand(createObject(CLSID_WinServiceController), "isExist",
			Dictionary({ { "name", c_sServiceName } }));
	}

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### waitState()
	/// Waits specified Status. Wrapper over WinServiceController.waitState().
	///  * name [str] - service name
	///  * state [int] - target service state. One of SERVICE_STOPPED, SERVICE_RUNNING etc.
	///  * timeout [int, opt] - wait in millisecond (while stopping). Default 60000.
	///  If timeout is occurred, throws LimitExceeded.
	///
	else if (vCommand == "waitState")
	{
		return execCommand(createObject(CLSID_WinServiceController), "waitState",
			Dictionary({
				{ "name", c_sServiceName },
				{ "state", vParams["state"]},
				{ "timeout", vParams.get("timeout", 60000)}
				}));
	}

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### uninstall()
	/// Uninstalls service from the system
	///
	else if (vCommand == "uninstall")
		return uninstall(vParams);

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### start()
	/// Starts service
	///
	else if (vCommand == "start")
	{
		std::string sStartMode = getCatalogData("app.config.serviceStartMode", "auto");
		Size nStartMode = (sStartMode == "auto") ? SERVICE_AUTO_START :
			((sStartMode == "manual") ? SERVICE_DEMAND_START : SERVICE_DISABLED);

		return execCommand(createObject(CLSID_WinServiceController), "start", Dictionary({ 
			{ "name", c_sServiceName }, 
			{ "startMode",  nStartMode}
		}));
	}

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### stop()
	/// Stops service
	///
	else if (vCommand == "stop")
	{
		return stopService();
	}

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### warmupStaticEngine()
	/// Starts loading the openedr_static engine on a background thread.
	///  * returns immediately; the load runs in parallel with the rest of startup.
	///
	else if (vCommand == "warmupStaticEngine")
	{
		cmd::warmUpStaticEngine();
		return Dictionary({ { "started", true } });
	}

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### startSigmaScanTimer()
	/// Starts the in-process timer that runs the Sigma (Hayabusa) event-log scan
	///  * intervalMs [int] - period in milliseconds; 0 or missing disables it.
	///
	else if (vCommand == "startSigmaScanTimer")
	{
		// Read as text and parse: getCatalogData is the config accessor this class
		// has, and the period is a plain integer in debug.cfg.
		const std::string sInterval = getCatalogData("app.config.extern.debug.sigmaScan.intervalMs", "0");
		unsigned nInterval = 0;
		try
		{
			nInterval = sInterval.empty() ? 0u : static_cast<unsigned>(std::stoul(sInterval));
		}
		catch (...)
		{
			nInterval = 0;   // unparseable means disabled, not "scan every tick"
		}
		cmd::startSigmaScanTimer(nInterval);
		return Dictionary({ { "intervalMs", nInterval } });
	}
	else if (vCommand == "startCanaryProtection")
	{
		const size_t nCount = cmd::startCanaryProtection();
		return Dictionary({ { "deployed", nCount } });
	}
	else if (vCommand == "stopCanaryProtection")
	{
		const size_t nRemoved = cmd::stopCanaryProtection();
		return Dictionary({ { "removed", nRemoved } });
	}
	else if (vCommand == "syncCanaryProtection")
	{
		const size_t nSynced = cmd::syncCanaryProtection();
		return Dictionary({ { "synced", nSynced } });
	}
	else if (vCommand == "reloadRansomwareConfig")
	{
		const std::string sPath = vParams.get("path", "C:\\ProgramData\\edrsvc\\ransomware_config.json");
		const std::string sExpectedSha256 = vParams.get("expectedSha256", "");
		const bool fLoaded = cmd::reloadRansomwareConfigFromFile(sPath, sExpectedSha256);
		return Dictionary({ { "loaded", fLoaded }, { "path", sPath } });
	}

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### allowUnload()
	/// Disable/enable services stopping
	///  * value [bool] - value to set;
	///
	else if (vCommand == "allowUnload")
	{
		allowUnload( vParams["value"] );
		return {};
	}

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### update()
	/// Update service components
	///  * url [str,opt] - download ur;
	///  * version [str,opt] - new version
	///
	else if (vCommand == "update")
		return update(vParams);

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### getServiceInfo()
	/// Get information about service (for format result see queryStatus() of WinServiceController)
	///
	else if (vCommand == "getServiceInfo")
	{
		return execCommand(createObject(CLSID_WinServiceController), "queryStatus",
			Dictionary({ { "name", c_sServiceName } }));

	}

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### setServiceData()
	/// Set service-specific data
	///   * name - name of data 
	///   * data - data (string, integer)
	///
	else if (vCommand == "setServiceData")
	{
		saveServiceData(vParams["name"], vParams["data"]);
		return true;
	}

	///
	/// @fn Variant WinService::execute()
	///
	/// ##### runInstance()
	/// Run edr instance with specific args
	///   * args - params for command line
	///
	else if (vCommand == "runInstance")
	{
		const std::wstring args = vParams["args"];
		runInstance(args);
		return true;
	}

	return Application::execute(vCommand, vParams);

	TRACE_END(FMT("Error during processing of the command <" << vCommand << ">"));
}

} // namespace win
} // namespace cmd
/// @}

#pragma once

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "Advapi32.lib")

namespace cmd::openedr_static
{
	struct ResourceRoot
	{
		std::wstring path;
		const char* source = "dll-directory";
	};

	inline bool HasEngineResources(const std::filesystem::path& root) noexcept
	{
		try
		{
			std::error_code ec;
			if (std::filesystem::is_regular_file(root / L"openedr_cloud.dll", ec) ||
				std::filesystem::is_regular_file(root / L"openedr_static.dll", ec))
				return true;

			for (const auto* name : { L"models", L"database", L"yara_rules", L"rules",
				L"signer_rules", L"hydradragonsig_rules", L"hayabusa_rules" })
			{
				if (std::filesystem::is_directory(root / name, ec))
					return true;
			}
		}
		catch (...) {}
		return false;
	}

	inline ResourceRoot FindResourceRoot() noexcept
	{
		try
		{
			for (const auto* valName : { L"RULES_PATH", L"DATABASE_PATH" })
			{
				for (const auto* subKey : { L"Software\\Owlyshield", L"Software\\Owlyshield\\SDK" })
				{
					wchar_t regPath[MAX_PATH] = {};
					DWORD regPathBytes = sizeof(regPath);
					if (::RegGetValueW(HKEY_LOCAL_MACHINE, subKey,
						valName, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr,
						regPath, &regPathBytes) == ERROR_SUCCESS)
					{
						const auto p = std::filesystem::path(regPath);
						if (HasEngineResources(p))
							return { p.wstring(), "registry" };
						if (HasEngineResources(p.parent_path()))
							return { p.parent_path().wstring(), "registry-parent" };
					}
				}
			}

			wchar_t exePath[MAX_PATH] = {};
			DWORD exeLength = ::GetModuleFileNameW(nullptr, exePath, MAX_PATH);
			if (exeLength > 0 && exeLength < MAX_PATH)
			{
				const auto exeDir = std::filesystem::path(exePath).parent_path();
				if (HasEngineResources(exeDir))
					return { exeDir.wstring(), "service-executable" };
			}

			wchar_t programFiles[MAX_PATH] = {};
			DWORD pfLength = ::GetEnvironmentVariableW(L"ProgramFiles", programFiles, MAX_PATH);
			if (pfLength > 0 && pfLength < MAX_PATH)
			{
				const auto root = std::filesystem::path(programFiles) /
					L"HydraDragonAntivirus" / L"OpenEDR";
				if (HasEngineResources(root))
					return { root.wstring(), "ProgramFiles" };
			}
		}
		catch (...) {}
		return {};
	}

	inline std::string ToUtf8(const std::wstring& value)
	{
		if (value.empty())
			return {};
		int size = ::WideCharToMultiByte(CP_UTF8, 0, value.data(),
			static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
		if (size <= 0)
			return "<path conversion failed>";
		std::string result(static_cast<size_t>(size), '\0');
		::WideCharToMultiByte(CP_UTF8, 0, value.data(),
			static_cast<int>(value.size()), result.data(), size, nullptr, nullptr);
		return result;
	}

	inline bool WriteLog(const char* event, const std::string& details) noexcept
	{
		try
		{
			wchar_t programData[MAX_PATH] = {};
			DWORD length = ::GetEnvironmentVariableW(L"ProgramData", programData, MAX_PATH);
			if (length == 0 || length >= MAX_PATH)
				return false;

			const std::filesystem::path dir = std::filesystem::path(programData) / L"edrsvc" / L"log";
			std::error_code ec;
			std::filesystem::create_directories(dir, ec);
			if (ec)
				return false;

			static std::mutex mutex;
			std::lock_guard<std::mutex> lock(mutex);
			const auto path = dir / L"openedr_static.log";
			bool rotate = false;
			WIN32_FILE_ATTRIBUTE_DATA attributes = {};
			if (::GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes))
			{
				ULARGE_INTEGER size = {};
				size.LowPart = attributes.nFileSizeLow;
				size.HighPart = attributes.nFileSizeHigh;
				rotate = size.QuadPart >= 8ULL * 1024 * 1024;
			}

			SYSTEMTIME now = {};
			::GetLocalTime(&now);
			std::ofstream output(path, std::ios::binary |
				(rotate ? std::ios::trunc : std::ios::app));
			if (!output)
				return false;

			if (rotate)
				output << "log rotated at 8 MiB\n";
			output << now.wYear << '-';
			output.width(2); output.fill('0'); output << now.wMonth << '-';
			output.width(2); output << now.wDay << ' ';
			output.width(2); output << now.wHour << ':';
			output.width(2); output << now.wMinute << ':';
			output.width(2); output << now.wSecond << '.';
			output.width(3); output << now.wMilliseconds;
			output << " [" << event << "] ";
			for (char ch : details)
				output.put((ch == '\r' || ch == '\n') ? ' ' : ch);
			output << '\n';
			return output.good();
		}
		catch (...)
		{
			return false;
		}
	}

	inline HMODULE LoadModule(const char* caller, DWORD* errorOut = nullptr) noexcept
	{
		try
		{
			for (const auto* dllName : { L"openedr_cloud.dll", L"openedr_static.dll" })
			{
				if (HMODULE loaded = ::GetModuleHandleW(dllName))
				{
					if (errorOut)
						*errorOut = ERROR_SUCCESS;
					wchar_t modulePath[MAX_PATH] = {};
					DWORD length = ::GetModuleFileNameW(loaded, modulePath, MAX_PATH);
					WriteLog("load", std::string(caller) + " already loaded: " +
						(length > 0 && length < MAX_PATH ? ToUtf8(modulePath) : "<path unavailable>"));
					return loaded;
				}
			}

			std::vector<std::pair<std::wstring, DWORD>> failures;
			auto tryPath = [&failures](const std::wstring& path) -> HMODULE
			{
				if (path.empty())
					return nullptr;
				HMODULE module = ::LoadLibraryExW(path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
				if (!module)
				{
					const DWORD error = ::GetLastError();
					failures.emplace_back(path, error);
				}
				return module;
			};

			std::wstring exePath(MAX_PATH, L'\0');
			DWORD exeLength = ::GetModuleFileNameW(nullptr, exePath.data(), MAX_PATH);
			if (exeLength > 0 && exeLength < MAX_PATH)
			{
				exePath.resize(exeLength);
				const auto exeDir = std::filesystem::path(exePath).parent_path();
				// The shipped layout keeps the static/cloud DLLs next to edrsvc.exe,
				// in edrgui\ or bin\ (the UI/portable folders). Without the subfolder
				// probes LoadLibrary failed with win32=126 (ERROR_MOD_NOT_FOUND) and
				// file scanning stayed disabled.
				for (const auto& dir : {
					exeDir,
					exeDir / L"edrgui",
					exeDir / L"bin",
					exeDir.parent_path(),
					exeDir.parent_path() / L"edrgui",
					exeDir.parent_path() / L"bin",
				})
				{
					for (const auto* dllName : { L"openedr_cloud.dll", L"openedr_static.dll" })
					{
						HMODULE module = tryPath((dir / dllName).wstring());
						if (module)
						{
							if (errorOut)
								*errorOut = ERROR_SUCCESS;
							wchar_t modulePath[MAX_PATH] = {};
							DWORD length = ::GetModuleFileNameW(module, modulePath, MAX_PATH);
							WriteLog("load", std::string(caller) + " loaded: " +
								(length > 0 && length < MAX_PATH ? ToUtf8(modulePath) : "<path unavailable>"));
							return module;
						}
					}
				}
			}
			else
				failures.emplace_back(L"<service executable path>", ::GetLastError());

			wchar_t programFiles[MAX_PATH] = {};
			DWORD pfLength = ::GetEnvironmentVariableW(L"ProgramFiles", programFiles, MAX_PATH);
			if (pfLength > 0 && pfLength < MAX_PATH)
			{
				const auto root = std::filesystem::path(programFiles) / L"HydraDragonAntivirus" / L"OpenEDR";
				for (const auto& dir : { root, root / L"edrgui", root / L"bin" })
				{
					for (const auto* dllName : { L"openedr_cloud.dll", L"openedr_static.dll" })
					{
						HMODULE module = tryPath((dir / dllName).wstring());
						if (module)
						{
							if (errorOut)
								*errorOut = ERROR_SUCCESS;
							wchar_t modulePath[MAX_PATH] = {};
							DWORD length = ::GetModuleFileNameW(module, modulePath, MAX_PATH);
							WriteLog("load", std::string(caller) + " loaded: " +
								(length > 0 && length < MAX_PATH ? ToUtf8(modulePath) : "<path unavailable>"));
							return module;
						}
					}
				}
			}
			else
				failures.emplace_back(L"%ProgramFiles%", ::GetLastError());

			std::ostringstream message;
			message << caller << " failed to load openedr_cloud.dll / openedr_static.dll";
			for (const auto& failure : failures)
				message << "; path=" << ToUtf8(failure.first) << " win32=" << failure.second;
			static std::atomic<bool> failureLogged{ false };
			if (!failureLogged.exchange(true))
				WriteLog("load-failed", message.str());
			if (errorOut)
				*errorOut = failures.empty() ? ERROR_MOD_NOT_FOUND : failures.back().second;
		}
		catch (...)
		{
			WriteLog("load-failed", std::string(caller) + " loader raised an exception");
			if (errorOut)
				*errorOut = ERROR_GEN_FAILURE;
		}
		return nullptr;
	}

	inline HMODULE EnsureInitialized(const char* caller, DWORD* errorOut = nullptr) noexcept
	{
		static std::mutex mutex;
		static HMODULE module = nullptr;
		static DWORD lastError = ERROR_SUCCESS;
		static ULONGLONG lastAttempt = 0;
		std::lock_guard<std::mutex> lock(mutex);
		if (module)
		{
			if (errorOut)
				*errorOut = ERROR_SUCCESS;
			return module;
		}

		const ULONGLONG now = ::GetTickCount64();
		if (lastAttempt != 0 && now - lastAttempt < 5000)
		{
			if (errorOut)
				*errorOut = lastError;
			return nullptr;
		}
		lastAttempt = now;

		module = LoadModule(caller, &lastError);
		if (!module)
		{
			if (errorOut)
				*errorOut = lastError;
			return nullptr;
		}

		auto init = reinterpret_cast<int32_t (*)(const char*)>(
			::GetProcAddress(module, "openedr_cloud_init"));
		if (!init)
		{
			init = reinterpret_cast<int32_t (*)(const char*)>(
				::GetProcAddress(module, "openedr_static_init"));
		}
		if (!init)
		{
			lastError = ERROR_PROC_NOT_FOUND;
			WriteLog("exports-missing", std::string(caller) + " missing openedr_cloud_init / openedr_static_init");
			module = nullptr;
			if (errorOut)
				*errorOut = lastError;
			return nullptr;
		}

		const ResourceRoot resourceRoot = FindResourceRoot();
		const std::string resourcePath = ToUtf8(resourceRoot.path);
		const int result = init(resourcePath.empty() ? nullptr : resourcePath.c_str());
		if (result != 0)
		{
			lastError = ERROR_DLL_INIT_FAILED;
			WriteLog("init-failed", std::string(caller) + " openedr_static_init returned " +
				std::to_string(result) + "; resource_base=" +
				(resourcePath.empty() ? "<DLL directory>" : resourcePath) +
				"; source=" + resourceRoot.source);
			module = nullptr;
			if (errorOut)
				*errorOut = lastError;
			return nullptr;
		}

		lastError = ERROR_SUCCESS;
		WriteLog("init", std::string(caller) + " engine initialized; resource_base=" +
			(resourcePath.empty() ? "<DLL directory>" : resourcePath) +
			"; source=" + resourceRoot.source);
		if (errorOut)
			*errorOut = ERROR_SUCCESS;
		return module;
	}
}

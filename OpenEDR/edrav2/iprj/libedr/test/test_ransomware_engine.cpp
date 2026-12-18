//
// edrav2.ut_libedr project
//
// Unit tests for native C++ RansomwareEngine (scoring, canary, header/entropy
// mismatch, path history, ransom note, abnormal extension, parent-child, GC).
//

#include "pch.h"
#include "..\src\ransomware_engine.h"
#include <filesystem>
#include <vector>

using namespace cmd::edr;

TEST_CASE("ransomware.NormalizationAndHelpers")
{
	CHECK(removeAdsFromPath("C:\\Users\\alice\\doc.txt:Zone.Identifier") == "C:\\Users\\alice\\doc.txt");
	CHECK(normalizeFilePath("\\\\?\\C:/Users/Alice/Report.DOCX:Zone.Identifier") == "c:\\users\\alice\\report.docx");
	CHECK(normalizeFilePath("\\Device\\Mup\\server\\share\\file.pdf") == "\\\\server\\share\\file.pdf");
	CHECK(isSmbOrUncPath("\\\\fileserver\\finance\\q1.xlsx") == true);
	CHECK(isSmbOrUncPath("\\Device\\Mup\\fileserver\\finance\\q1.xlsx") == true);
	CHECK(isOfficeLockFile("C:\\Users\\alice\\~$budget.xlsx") == true);
	CHECK(isOfficeLockFile("C:\\Users\\alice\\.~lock.report.odt#") == true);
	CHECK(isOfficeLockFile("C:\\Users\\alice\\budget.xlsx") == false);
	CHECK(extractExtensionClean("c:\\data\\report.pdf:zone.identifier") == "pdf");
	CHECK(extractStemPath("c:\\data\\report.pdf.locked") == "c:\\data\\report");

	// Entropy sanity: uniform vs varied bytes
	std::vector<uint8_t> zeros(512, 0x41);
	CHECK(computeShannonEntropy(zeros.data(), zeros.size()) == Approx(0.0).margin(0.001));
	std::vector<uint8_t> varied(256);
	for (size_t i = 0; i < 256; ++i) varied[i] = static_cast<uint8_t>(i);
	CHECK(computeShannonEntropy(varied.data(), varied.size()) == Approx(8.0).margin(0.001));
}

TEST_CASE("ransomware.ExtensionAnalysisAndHeaderEntropy")
{
	RansomwareEngine engine;
	auto info = engine.analyzeExtension("c:\\data\\invoice.pdf.locked");
	CHECK(info.hasMultipleExtensions);
	CHECK(info.hasKnownSubExtension);
	CHECK(info.isBlocklisted);
	CHECK(!info.isKnown);

	auto weird = engine.analyzeExtension("c:\\data\\notes.abc$1");
	CHECK(weird.hasAbnormalChars);

	const ExtensionProfile* pdf = engine.findExtensionProfile("pdf");
	REQUIRE(pdf != nullptr);
	CHECK(!engine.checkHeaderMismatch("255044462d312e37", *pdf));
	CHECK(engine.checkHeaderMismatch("deadbeefcafebabe", *pdf));

	const ExtensionProfile* zip = engine.findExtensionProfile("zip");
	REQUIRE(zip != nullptr);
	CHECK(!zip->lowEntropy); // Compressed archive must not trip low-entropy mismatch
}

TEST_CASE("ransomware.RansomNoteDetectionAndObfuscation")
{
	RansomwareEngine engine;
	CHECK(engine.isRansomNoteName("HOW_TO_RESTORE_FILES.txt", "txt"));
	CHECK(engine.isRansomNoteName("_R_E_A_D___T_H_I_S___.hta", "hta"));
	CHECK(engine.isRansomNoteName("DECRYPT_INSTRUCTIONS.html", "html"));
	CHECK(!engine.isRansomNoteName("monthly_report.pdf", "pdf"));
	CHECK(!engine.isRansomNoteName("readme.exe", "exe"));
}

TEST_CASE("ransomware.CanaryDeployDetectAndCleanup")
{
	const auto tmpBase = std::filesystem::temp_directory_path() / "hd_ut_canary";
	std::filesystem::remove_all(tmpBase);
	const std::string profile = (tmpBase / "user1").string();
	const std::string drive = (tmpBase / "driveD").string();
	std::filesystem::create_directories(profile);
	std::filesystem::create_directories(drive);

	RansomwareEngine engine;
	const size_t deployed = engine.deployCanaries({ profile }, { drive });
	CHECK(deployed > 0);
	const auto paths = engine.deployedCanaryPaths();
	REQUIRE(!paths.empty());
	CHECK(engine.isCanaryPath(paths.front()));

	// Open alone must not trigger
	RansomwareFileEvent openEv;
	openEv.pid = 4242;
	openEv.timestampMs = 1000;
	openEv.op = FileOp::Open;
	openEv.filePath = paths.front();
	CHECK(!engine.evaluateFileEvent(openEv).triggered);

	// Overwrite must immediately trigger canary alert
	RansomwareFileEvent writeEv;
	writeEv.pid = 4242;
	writeEv.timestampMs = 1500;
	writeEv.op = FileOp::Overwrite;
	writeEv.filePath = paths.front();
	writeEv.entropy = 7.95;
	auto alert = engine.evaluateFileEvent(writeEv);
	CHECK(alert.triggered);
	CHECK(alert.canaryAlert);
	CHECK(alert.totalScore >= 100.0);
	CHECK(alert.recommendedAction == "kill_and_rollback");

	// Cleanup removes all deployed files
	const size_t removed = engine.cleanupCanaries();
	CHECK(removed == deployed);
	std::filesystem::remove_all(tmpBase);
}

TEST_CASE("ransomware.CumulativeScorePathHistoryAndParentChild")
{
	ScoreConfig cfg;
	cfg.processAlertScoreThreshold = 5.0;
	cfg.parentChildAlertScoreThreshold = 6.0;
	RansomwareEngine engine(cfg);
	engine.registerParentChild(100, 200);

	// Duplicate suppression: same event within 200ms counted once
	RansomwareFileEvent ev;
	ev.pid = 200;
	ev.parentPid = 100;
	ev.timestampMs = 10000;
	ev.op = FileOp::Create;
	ev.filePath = "D:\\Shared\\doc0.txt";
	ev.entropy = 7.95;
	ev.headerHex = "deadbeef";
	CHECK(!engine.evaluateFileEvent(ev).triggered);
	ev.timestampMs = 10050;
	CHECK(!engine.evaluateFileEvent(ev).triggered);

	// Multi-file SMB ransomware pattern (delete original + create encrypted + rename to blocklist)
	bool triggered = false;
	RansomwareAlert lastAlert;
	for (int i = 1; i <= 15 && !triggered; ++i)
	{
		RansomwareFileEvent d;
		d.pid = 200;
		d.parentPid = 100;
		d.timestampMs = 10000 + static_cast<uint64_t>(i * 1000);
		d.op = FileOp::Rename;
		d.previousPath = "\\\\server\\share\\file" + std::to_string(i) + ".txt";
		d.filePath = "\\\\server\\share\\file" + std::to_string(i) + ".txt.locked";
		d.entropy = 7.98;
		d.headerHex = "aabbccdd";
		lastAlert = engine.evaluateFileEvent(d);
		if (lastAlert.triggered)
			triggered = true;
	}
	CHECK(triggered);
	CHECK(lastAlert.totalScore >= cfg.processAlertScoreThreshold);
	CHECK(lastAlert.eventsSummary["rename"] > 0);

	// Subsequent events suppressed by stopActiveAnalysis
	RansomwareFileEvent after;
	after.pid = 200;
	after.timestampMs = 50000;
	after.op = FileOp::Delete;
	after.filePath = "C:\\Data\\extra.txt";
	CHECK(!engine.evaluateFileEvent(after).triggered);

	// Garbage collection removes stale processes
	engine.garbageCollect(10000000);
	CHECK(engine.trackedProcessCount() == 0);
}

TEST_CASE("ransomware.HotReloadAndDiagnosticShadowAndExtendedMap")
{
	RansomwareEngine prod;
	const std::string cfgJson = R"json({
		"processAlertScoreThreshold": 4.0,
		"diagnosticShadowEnabled": true,
		"ignorePaths": [ "\\custom_safe_dir\\" ],
		"ransomwareExtensions": [ "mynewransom" ]
	})json";
	REQUIRE(prod.loadConfigFromJson(cfgJson));
	CHECK(prod.config().processAlertScoreThreshold == Approx(4.0));
	CHECK(prod.isDiagnosticShadowEnabled());
	CHECK(prod.isKnownRansomwareExtension("mynewransom"));
	CHECK(prod.isKnownRansomwareExtension("ransomhub"));
	CHECK(prod.findExtensionProfile("vmdk") != nullptr);
	CHECK(prod.findExtensionProfile("vhdx") != nullptr);
	CHECK(prod.findExtensionProfile("kdbx") != nullptr);
	CHECK(prod.findExtensionProfile("one") != nullptr);

	// Custom ignore path suppresses alert
	RansomwareFileEvent ignored;
	ignored.pid = 777;
	ignored.timestampMs = 1000;
	ignored.op = FileOp::Rename;
	ignored.previousPath = "C:\\custom_safe_dir\\a.txt";
	ignored.filePath = "C:\\custom_safe_dir\\a.txt.mynewransom";
	ignored.entropy = 7.99;
	CHECK(!prod.evaluateFileEvent(ignored).triggered);

	// Parallel diagnostic shadow instance stays isolated from production state
	auto& diag = RansomwareEngine::diagnosticInstance();
	diag.reset();
	diag.registerCanaryPath("C:\\diag\\canary.docx");
	RansomwareFileEvent dEv;
	dEv.pid = 888;
	dEv.timestampMs = 2000;
	dEv.op = FileOp::Overwrite;
	dEv.filePath = "C:\\diag\\canary.docx";
	CHECK(diag.evaluateFileEvent(dEv).canaryAlert);
	CHECK(!prod.isCanaryPath("C:\\diag\\canary.docx"));
	diag.reset();
}

TEST_CASE("ransomware.ReplayBenchmarkTprAndFp")
{
	ScoreConfig cfg;
	cfg.processAlertScoreThreshold = 10.0;
	RansomwareEngine engine(cfg);
	engine.registerCanaryPath("C:\\Users\\alice\\Documents\\aa_hd_canary\\enterprise_report.docx");

	auto runBenignWorkload = [&](int64_t pid, int kind) -> bool {
		for (int i = 0; i < 40; ++i)
		{
			RansomwareFileEvent ev;
			ev.pid = pid;
			ev.timestampMs = 1000 + static_cast<uint64_t>(i * 500);
			if (kind == 0)
			{
				// Office lock files
				ev.op = FileOp::Create;
				ev.filePath = "C:\\Users\\alice\\Documents\\~$report" + std::to_string(i) + ".docx";
				ev.entropy = 7.9;
			}
			else if (kind == 1)
			{
				// Legitimate compressed archives with valid ZIP magic header
				ev.op = FileOp::Create;
				ev.filePath = "C:\\Users\\alice\\Downloads\\archive" + std::to_string(i) + ".zip";
				ev.headerHex = "504b030414000000";
				ev.entropy = 7.95;
			}
			else if (kind == 2)
			{
				// Normal plaintext source edits
				ev.op = FileOp::Modify;
				ev.filePath = "C:\\Users\\alice\\src\\module" + std::to_string(i) + ".cpp";
				ev.entropy = 4.6;
			}
			else
			{
				// Browser cache path
				ev.op = FileOp::Overwrite;
				ev.filePath = "C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data\\cache_" + std::to_string(i);
				ev.entropy = 7.99;
			}
			if (engine.evaluateFileEvent(ev).triggered)
				return true;
		}
		return false;
	};

	int fpCount = 0;
	for (int k = 0; k < 4; ++k)
		if (runBenignWorkload(1000 + k, k))
			++fpCount;
	CHECK(fpCount == 0);

	// Malicious replay scenarios: canary hit, in-place encryption, rename+blocklist storm
	int tpCount = 0;
	{
		RansomwareFileEvent c;
		c.pid = 2001; c.timestampMs = 5000; c.op = FileOp::Overwrite;
		c.filePath = "C:\\Users\\alice\\Documents\\aa_hd_canary\\enterprise_report.docx";
		c.entropy = 7.99;
		if (engine.evaluateFileEvent(c).triggered) ++tpCount;
	}
	{
		bool hit = false;
		for (int i = 0; i < 30 && !hit; ++i)
		{
			RansomwareFileEvent e;
			e.pid = 2002; e.timestampMs = 5000 + static_cast<uint64_t>(i * 300);
			e.op = FileOp::Overwrite;
			e.filePath = "D:\\Data\\doc" + std::to_string(i) + ".txt";
			e.entropy = 7.97;
			e.headerHex = "deadbeefcafebabe";
			hit = engine.evaluateFileEvent(e).triggered;
		}
		if (hit) ++tpCount;
	}
	{
		bool hit = false;
		for (int i = 0; i < 30 && !hit; ++i)
		{
			RansomwareFileEvent e;
			e.pid = 2003; e.timestampMs = 5000 + static_cast<uint64_t>(i * 300);
			e.op = FileOp::Rename;
			e.previousPath = "\\\\srv\\share\\sheet" + std::to_string(i) + ".docx";
			e.filePath = "\\\\srv\\share\\sheet" + std::to_string(i) + ".docx.locked";
			e.entropy = 7.98;
			e.headerHex = "0102030405060708";
			hit = engine.evaluateFileEvent(e).triggered;
		}
		if (hit) ++tpCount;
	}
	CHECK(tpCount == 3);
}

TEST_CASE("ransomware.VerifiedHotReloadAndVersionGate")
{
	CHECK(RansomwareEngine::isVersionCompatible("1.0.0", "1.0.0"));
	CHECK(RansomwareEngine::isVersionCompatible("0.9.5", "1.0.0"));
	CHECK(!RansomwareEngine::isVersionCompatible("2.0.0", "1.0.0"));
	CHECK(!RansomwareEngine::isVersionCompatible("1.0.1", "1.0.0"));

	RansomwareEngine eng;
	const std::string badVerJson = R"json({"minEndpointVersion":"9.9.0","processAlertScoreThreshold":2.0})json";
	CHECK(!eng.loadConfigFromJsonVerified(badVerJson));
	CHECK(eng.config().processAlertScoreThreshold != Approx(2.0));

	const std::string goodJson = R"json({"minEndpointVersion":"1.0.0","processAlertScoreThreshold":7.5})json";
	// Wrong SHA-256 rejected
	CHECK(!eng.loadConfigFromJsonVerified(goodJson, "0000000000000000000000000000000000000000000000000000000000000000"));
	// Compatible version with empty hash accepted
	REQUIRE(eng.loadConfigFromJsonVerified(goodJson));
	CHECK(eng.config().processAlertScoreThreshold == Approx(7.5));
}

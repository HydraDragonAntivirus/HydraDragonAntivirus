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

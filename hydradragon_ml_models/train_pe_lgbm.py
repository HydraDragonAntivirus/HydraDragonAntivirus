#!/usr/bin/env python3
"""
HydraDragon ML Model Trainer (Python Edition)
Extracts standard Microsoft PE/COFF + x86 Assembly features from binaries,
trains an ultra-fast LightGBM model with class balancing, and exports to ONNX.
"""

import os
import sys
import math
import struct
import shutil
import argparse
import json
from concurrent.futures import ProcessPoolExecutor, as_completed
import numpy as np
import pefile
from iced_x86 import Decoder, DecoderOptions, Mnemonic
import lightgbm as lgb
import joblib
from sklearn.model_selection import train_test_split
from sklearn.metrics import confusion_matrix
import onnxmltools
from onnxmltools.convert.common.data_types import FloatTensorType

import dataset_paths

FEATURE_NAMES = [
    "size_of_optional_header", "coff_characteristics", "machine",
    "major_linker_version", "minor_linker_version", "size_of_code",
    "size_of_initialized_data", "size_of_uninitialized_data",
    "address_of_entry_point", "image_base", "section_alignment",
    "file_alignment", "major_operating_system_version",
    "minor_operating_system_version", "major_image_version",
    "minor_image_version", "major_subsystem_version",
    "minor_subsystem_version", "size_of_image", "size_of_headers",
    "checksum", "subsystem", "dll_characteristics",
    "size_of_stack_reserve", "size_of_stack_commit", "size_of_heap_reserve",
    "size_of_heap_commit", "loader_flags", "number_of_rva_and_sizes",
    "export_table_size", "import_table_size", "resource_table_size",
    "exception_table_size", "certificate_table_size", "base_relocation_table_size",
    "debug_table_size", "tls_table_size", "load_config_table_size",
    "bound_import_table_size", "iat_table_size", "delay_import_table_size",
    "clr_runtime_header_size", "imports_count", "exports_count",
    "resources_count", "sections_count", "overlay_exists", "overlay_size",
    "sec_entropy_mean", "sec_entropy_min", "sec_entropy_max",
    "total_instructions", "total_add_instructions", "total_mov_instructions",
    "is_likely_packed", "add_mov_ratio", "instructions_per_kb",
    "num_tls_callbacks", "num_delay_imports", "num_reloc_entries",
    "num_reloc_blocks", "num_bound_imports", "num_debug_entries",
    "cert_size", "has_rich_header"
]


def ln1p(x):
    if x is None or math.isnan(x) or x <= 0:
        return 0.0
    return float(math.log1p(x))


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    for c in counts:
        if c > 0:
            p = c / length
            ent -= p * math.log2(p)
    return float(ent)


def extract_pe_features_from_data(data: bytes):
    if not data or len(data) < 64 or data[:2] != b"MZ":
        return None

    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories()
    except Exception:
        return None

    try:
        coff = pe.FILE_HEADER
        opt = pe.OPTIONAL_HEADER

        # Basic headers
        size_of_optional_header = ln1p(coff.SizeOfOptionalHeader)
        coff_characteristics = ln1p(coff.Characteristics)
        machine = ln1p(coff.Machine)

        major_linker_version = float(opt.MajorLinkerVersion)
        minor_linker_version = float(opt.MinorLinkerVersion)
        size_of_code = ln1p(opt.SizeOfCode)
        size_of_initialized_data = ln1p(opt.SizeOfInitializedData)
        size_of_uninitialized_data = ln1p(opt.SizeOfUninitializedData)
        address_of_entry_point = ln1p(opt.AddressOfEntryPoint)
        image_base = ln1p(opt.ImageBase)
        section_alignment = ln1p(opt.SectionAlignment)
        file_alignment = ln1p(opt.FileAlignment)
        major_os_version = float(opt.MajorOperatingSystemVersion)
        minor_os_version = float(opt.MinorOperatingSystemVersion)
        major_image_version = float(opt.MajorImageVersion)
        minor_image_version = float(opt.MinorImageVersion)
        major_subsystem_version = float(opt.MajorSubsystemVersion)
        minor_subsystem_version = float(opt.MinorSubsystemVersion)
        size_of_image = ln1p(opt.SizeOfImage)
        size_of_headers = ln1p(opt.SizeOfHeaders)
        checksum = ln1p(opt.CheckSum)
        subsystem = float(opt.Subsystem)
        dll_characteristics = ln1p(opt.DllCharacteristics)
        size_of_stack_reserve = ln1p(opt.SizeOfStackReserve)
        size_of_stack_commit = ln1p(opt.SizeOfStackCommit)
        size_of_heap_reserve = ln1p(opt.SizeOfHeapReserve)
        size_of_heap_commit = ln1p(opt.SizeOfHeapCommit)
        loader_flags = ln1p(opt.LoaderFlags)
        number_of_rva_and_sizes = ln1p(opt.NumberOfRvaAndSizes)

        # Data directories
        dir_sizes = [0.0] * 16
        if hasattr(opt, "DATA_DIRECTORY"):
            for i, d in enumerate(opt.DATA_DIRECTORY):
                if i < 16 and hasattr(d, "Size"):
                    dir_sizes[i] = ln1p(d.Size)

        export_table_size = dir_sizes[0]
        import_table_size = dir_sizes[1]
        resource_table_size = dir_sizes[2]
        exception_table_size = dir_sizes[3]
        certificate_table_size = dir_sizes[4]
        base_relocation_table_size = dir_sizes[5]
        debug_table_size = dir_sizes[6]
        tls_table_size = dir_sizes[9]
        load_config_table_size = dir_sizes[10]
        bound_import_table_size = dir_sizes[11]
        iat_table_size = dir_sizes[12]
        delay_import_table_size = dir_sizes[13]
        clr_runtime_header_size = dir_sizes[14]

        # Imports & Exports count
        imports_count = 0.0
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                imports_count += len(entry.imports)
        imports_count = ln1p(imports_count)

        exports_count = 0.0
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            exports_count = float(len(pe.DIRECTORY_ENTRY_EXPORT.symbols))
        exports_count = ln1p(exports_count)

        # Resources count
        resources_count = 0.0
        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            resources_count = float(len(pe.DIRECTORY_ENTRY_RESOURCE.entries))
        resources_count = ln1p(resources_count)

        # Sections & Entropy
        sections = pe.sections
        sections_count = float(len(sections))
        entropies = [s.get_entropy() for s in sections]
        if entropies:
            sec_entropy_mean = float(np.mean(entropies))
            sec_entropy_min = float(np.min(entropies))
            sec_entropy_max = float(np.max(entropies))
        else:
            sec_entropy_mean = sec_entropy_min = sec_entropy_max = 0.0

        # Overlay detection
        overlay_exists = 0.0
        overlay_size = 0.0
        try:
            overlay_offset = pe.get_overlay_data_start_offset()
            if overlay_offset is not None and overlay_offset < len(data):
                overlay_exists = 1.0
                overlay_size = ln1p(len(data) - overlay_offset)
        except Exception:
            pass

        # Rich Header
        has_rich_header = 1.0 if b"Rich" in data[:4096] else 0.0

        # Relocations count
        num_reloc_blocks = 0.0
        num_reloc_entries = 0.0
        if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"):
            num_reloc_blocks = float(len(pe.DIRECTORY_ENTRY_BASERELOC))
            for base_reloc in pe.DIRECTORY_ENTRY_BASERELOC:
                num_reloc_entries += len(base_reloc.entries)
        num_reloc_blocks = ln1p(num_reloc_blocks)
        num_reloc_entries = ln1p(num_reloc_entries)

        # TLS callbacks
        num_tls_callbacks = 0.0
        if hasattr(pe, "DIRECTORY_ENTRY_TLS") and hasattr(pe.DIRECTORY_ENTRY_TLS.struct, "AddressOfCallBacks"):
            num_tls_callbacks = 1.0

        # Delay imports & bound imports
        num_delay_imports = ln1p(float(len(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []))))
        num_bound_imports = ln1p(float(len(getattr(pe, "DIRECTORY_ENTRY_BOUND_IMPORT", []))))
        num_debug_entries = ln1p(float(len(getattr(pe, "DIRECTORY_ENTRY_DEBUG", []))))
        cert_size = certificate_table_size

        # Disassembly snippet (first code section) with pure-Rust iced-x86 & pure ARM bitmask decoder
        total_instructions = 0.0
        total_add = 0.0
        total_mov = 0.0
        try:
            is_arm64 = (coff.Machine == 0xAA64)
            is_arm32 = (coff.Machine in (0x1C0, 0x1C2, 0x1C4))
            for section in sections:
                if section.Characteristics & 0x00000020:  # IMAGE_SCN_CNT_CODE
                    code_data = section.get_data()[:65536]  # inspect first 64KB
                    if is_arm64:
                        # ARM64: 4-byte fixed instructions
                        for offset in range(0, len(code_data) - 3, 4):
                            word = struct.unpack_from("<I", code_data, offset)[0]
                            total_instructions += 1
                            # ADD (immediate or shifted register)
                            if (word & 0x1F000000) == 0x0B000000 or (word & 0x7F000000) == 0x11000000:
                                total_add += 1
                            # MOVZ / MOVN / MOVK
                            elif (word & 0x7F800000) in (0x52800000, 0x12800000, 0x72800000):
                                total_mov += 1
                    elif is_arm32:
                        # ARM32: 4-byte instructions
                        for offset in range(0, len(code_data) - 3, 4):
                            word = struct.unpack_from("<I", code_data, offset)[0]
                            total_instructions += 1
                            if (word & 0x0C000000) == 0:
                                op = (word >> 21) & 0xF
                                if op == 0x4:  # ADD
                                    total_add += 1
                                elif op == 0xD:  # MOV
                                    total_mov += 1
                    else:
                        bitness = 64 if opt.Magic == 0x20B else 32
                        decoder = Decoder(bitness, code_data, ip=section.VirtualAddress, options=DecoderOptions.NONE)
                        for insn in decoder:
                            total_instructions += 1
                            if insn.mnemonic == Mnemonic.ADD:
                                total_add += 1
                            elif insn.mnemonic == Mnemonic.MOV:
                                total_mov += 1
                    break
        except Exception:
            pass

        likely_packed = 1.0 if (total_instructions > 0 and total_add > total_mov) else 0.0
        add_mov_ratio = min(10.0, total_add / total_mov) if total_mov > 0 else 0.0
        raw_size_of_image = float(opt.SizeOfImage)
        instructions_per_kb = (min(1000.0, total_instructions / (raw_size_of_image / 1024.0 + 1e-6))
                               if raw_size_of_image > 0 else 0.0)

        vector = [
            size_of_optional_header, coff_characteristics, machine,
            major_linker_version, minor_linker_version, size_of_code,
            size_of_initialized_data, size_of_uninitialized_data,
            address_of_entry_point, image_base, section_alignment,
            file_alignment, major_os_version, minor_os_version,
            major_image_version, minor_image_version, major_subsystem_version,
            minor_subsystem_version, size_of_image, size_of_headers,
            checksum, subsystem, dll_characteristics,
            size_of_stack_reserve, size_of_stack_commit, size_of_heap_reserve,
            size_of_heap_commit, loader_flags, number_of_rva_and_sizes,
            export_table_size, import_table_size, resource_table_size,
            exception_table_size, certificate_table_size, base_relocation_table_size,
            debug_table_size, tls_table_size, load_config_table_size,
            bound_import_table_size, iat_table_size, delay_import_table_size,
            clr_runtime_header_size, imports_count, exports_count,
            resources_count, sections_count, overlay_exists, overlay_size,
            sec_entropy_mean, sec_entropy_min, sec_entropy_max,
            ln1p(total_instructions), ln1p(total_add), ln1p(total_mov),
            likely_packed, add_mov_ratio, instructions_per_kb,
            num_tls_callbacks, num_delay_imports, num_reloc_entries,
            num_reloc_blocks, num_bound_imports, num_debug_entries,
            cert_size, has_rich_header
        ]
        return vector
    except Exception:
        return None


def extract_pe_features_from_file(filepath: str):
    if not filepath or not os.path.isfile(filepath):
        return None
    try:
        with open(filepath, "rb") as f:
            data = f.read()
    except Exception:
        return None
    return extract_pe_features_from_data(data)


def find_files(dir_path: str, max_files: int = 0):
    files = []
    for root, _, filenames in os.walk(dir_path):
        for f in filenames:
            files.append(os.path.join(root, f))
            if max_files > 0 and len(files) >= max_files:
                return files
    return files


class StandardTree:
    def __init__(self):
        self.nodes = []

    def emit(self):
        out = [struct.pack("<I", len(self.nodes))]
        for (i, f, t, l, r, leaf, w) in self.nodes:
            out.append(struct.pack("<IIfIIBf", i, f, t, l, r, 1 if leaf else 0, w))
        return b"".join(out)


def convert_lightgbm_standard(dump):
    trees = []
    for info in dump["tree_info"]:
        t, nxt = StandardTree(), [0]

        def new_id():
            nxt[0] += 1
            return nxt[0]
        queue = [(info["tree_structure"], 0)]
        nodes = {}
        while queue:
            node, nid = queue.pop(0)
            if "leaf_value" in node:
                nodes[nid] = (nid, 0, 0.0, 0, 0, True, float(node["leaf_value"]))
            else:
                l, r = new_id(), new_id()
                nodes[nid] = (nid, int(node["split_feature"]), float(node["threshold"]), l, r, False, 0.0)
                queue.append((node["left_child"], l))
                queue.append((node["right_child"], r))
        t.nodes = [nodes[k] for k in sorted(nodes)]
        trees.append(t)
    return trees


def split_cutoff(value):
    # Preserve x <= cutoff for float32 inputs even if nearest rounding goes up.
    rounded = np.float32(value)
    return float(np.nextafter(rounded, np.float32(-np.inf))) if float(rounded) > value else float(rounded)


def export_standard_tree_bundle(clf, out_path: str):
    dump = getattr(clf, 'booster_', clf).dump_model()
    trees = convert_lightgbm_standard(dump)
    for tree in trees:
        tree.nodes = [(i, f, split_cutoff(t), l, r, leaf, w)
                      for i, f, t, l, r, leaf, w in tree.nodes]
    raw = struct.pack("<I", len(trees)) + b"".join(t.emit() for t in trees)
    with open(out_path, "wb") as f:
        f.write(raw)
    print(f"  [+] Exported standard tree bundle: {out_path} ({len(raw):,} bytes, {len(trees)} trees)", flush=True)


def parse_args():
    parser = argparse.ArgumentParser(description="Train LightGBM PE Model and Export to ONNX")
    dataset_paths.add_args(parser, "windows")
    parser.add_argument("--output-onnx", type=str, default="pe_model.onnx", help="Output ONNX model path")
    parser.add_argument("--output-bin", type=str, default="pe_trees.bin",
                        help="Output binary tree bundle (openedr_static format)")
    parser.add_argument("--max-samples-per-class", type=int, default=0,
                        help="Max samples to train from each class (0 = unlimited)")
    parser.add_argument("--cache-file", type=str, default=None, help="Legacy single-file cache (joblib)")
    parser.add_argument("--chunk-dir", type=str, default="cache_chunks_pe", help="Directory to store feature chunks")
    parser.add_argument("--chunk-size", type=int, default=5000,
                        help="Number of files per disk chunk to avoid RAM blowup")
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 4, help="Feature extraction threads")
    parser.add_argument("--extract-only", action="store_true", help="Only extract chunks to disk, do not train")
    parser.add_argument("--train-only", action="store_true", help="Only train from existing chunk directory")
    parser.add_argument("--retry-crashes", action="store_true",
                        help="v2: extract only the files in pe_feature_dump_crashes.txt (after an emulator fix) into "
                             "chunk_pe_retry_*.joblib, keep every other chunk as it is, then train (or stop with "
                             "--extract-only)")
    parser.add_argument("--balance", action="store_true",
                        help="Old behaviour: undersample both classes to 50/50 (default: use ALL samples)")
    parser.add_argument("--max-benign-ratio", type=float, default=0.0,
                        help="Cap benign at N x malicious (0 = no cap, e.g. 4 = at most 4 benign per malicious)")
    parser.add_argument("--target-fpr", type=float, default=0.001,
                        help="Pick the threshold so at most this share of held-out benign is flagged (0.001 = 0.1%%)")
    parser.add_argument("--exclude-rows", type=str, default=None,
                        help="File of row keys to leave out of training (one per line, `#` comments), "
                             "e.g. the reviewed pe_label_noise_exclude.txt of find_pe_label_noise.py")
    parser.add_argument("--fp-weight", type=float, default=1.0,
                        help="Training weight of benign rows from the --fp-dirs folders (collected false "
                             "positives; 1 = no extra weight). Measured 2026-11-13 at 1/20/50: the held-out "
                             "collected FPs scored the same (1 of 8 still >= 0.95 at every weight), so it is opt-in")
    parser.add_argument("--fp-dirs", type=str, default="",
                        help="Comma-separated folder names: a benign file with one of them in its path is a "
                             "collected false positive (needs chunks that store paths)")
    parser.add_argument("--group-split", choices=("random", "cluster"), default="cluster",
                        help="random: the old row split (sibling samples of one family can land on both "
                             "sides, which inflates recall). cluster: near-duplicate clusters stay on one "
                             "side, so the test numbers are a real generalisation estimate")
    parser.add_argument("--group-clusters", type=int, default=4000,
                        help="Number of near-duplicate clusters for --group-split cluster")
    parser.add_argument("--no-sync", action="store_true", help="Do not copy pe_trees.bin into the engine model folders")
    parser.add_argument("--compare-size", action="store_true", help="Evaluate the 179-column baseline on the same v2 split")
    parser.add_argument("--features", choices=("v1", "v2"), default="v1",
                        help="v1: the 65 shell features (default). v2: unified model on the full feature "
                             "vector (shell + inner + meta + combined + size metrics, 185 "
                             "features), from pe_feature_dump "
                             "(openedr_static ml/pe_combined.rs); uses its own chunk folder")
    args = parser.parse_args()
    if args.compare_size and (args.features != 'v2' or args.group_split != 'cluster'):
        parser.error('--compare-size requires --features v2 --group-split cluster')
    if not 0 <= args.target_fpr < 1:
        parser.error("--target-fpr must be in [0, 1)")
    if args.fp_weight != 1 and not args.fp_dirs:
        parser.error("--fp-weight requires --fp-dirs")
    if args.features == "v2":
        if args.chunk_dir == "cache_chunks_pe":
            args.chunk_dir = "cache_chunks_pe_v2"
    return args

# ------------------------------------------------------------------ v2 (pe_feature_dump)


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PE_DUMP_EXE = os.path.join(BASE_DIR, "pe_feature_dump", "target", "release", "pe_feature_dump.exe")
# hydradragonemu (in-process) for the unpacker in pe_feature_dump.
EMU_DIR = os.path.normpath(os.path.join(BASE_DIR, "..", "OpenMalwareScannerPortable"))
# Feature names of the chunks being trained (v2: read from pe_feature_dump's header).
TRAIN_FEATURE_NAMES = list(FEATURE_NAMES)
PE_V2_FEATURE_COUNT = 185


CRASH_LOG = os.path.join(BASE_DIR, "pe_feature_dump_crashes.txt")


def _dump_v2(files, chunk_dir):
    """pe_feature_dump --v2 over `files`: (rows, names, paths), or None when the process
    died (a crash inside the emulator cannot be caught in-process). `paths` is the file of
    each row (the dump's first column is its line in the list), so a row can be traced back to its sample."""
    import csv
    import subprocess
    lst = os.path.join(chunk_dir, "_batch.lst")
    out = os.path.join(chunk_dir, "_batch.csv")
    with open(lst, "w", encoding="utf-8") as fh:
        fh.write("\n".join(files) + "\n")
    env = dict(os.environ, PATH=EMU_DIR + os.pathsep + os.environ.get("PATH", ""))
    code = subprocess.run([PE_DUMP_EXE, "--v2", "@" + lst, out], env=env,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    os.remove(lst)
    if code != 0:
        if os.path.exists(out):
            os.remove(out)
        return None
    with open(out, newline="", encoding="utf-8") as fh:
        rd = csv.reader(fh)
        names = next(rd)[1:]
        validate_v2_names(names, PE_DUMP_EXE)
        rows, paths = [], []
        for r in rd:
            rows.append([float(v) for v in r[1:]])
            paths.append(files[int(r[0])])  # column 0 is the 0-based line in the list
    os.remove(out)
    return rows, names, paths


def collect_features_v2(file_batch, chunk_dir):
    """v2 vectors of a batch with pe_feature_dump (the engine's own extractor). Returns
    (rows, names, paths); files it rejects (not a PE) are left out. When the tool dies on the
    batch it is split in halves until the files that crash it are found; those are
    skipped and listed in pe_feature_dump_crashes.txt (emulator bugs to fix)."""
    if not os.path.isfile(PE_DUMP_EXE):
        sys.exit(f"{PE_DUMP_EXE} not found: build it with `cargo build --release` in pe_feature_dump")
    ok = []
    for f in file_batch:
        try:
            f.encode("utf-8")
            ok.append(f)
        except UnicodeEncodeError:
            pass  # a UTF-8 list cannot hold the name (lone UTF-16 surrogate)
    rows, names, paths, crashed = [], None, [], []
    todo = [ok]
    while todo:
        part = todo.pop()
        if not part:
            continue
        r = _dump_v2(part, chunk_dir)
        if r is not None:
            rows.extend(r[0])
            names = names or r[1]
            paths.extend(r[2])
        elif len(part) == 1:
            crashed.append(part[0])
        else:
            todo += [part[len(part) // 2:], part[:len(part) // 2]]
    if crashed:
        with open(CRASH_LOG, "a", encoding="utf-8") as fh:
            fh.write("\n".join(crashed) + "\n")
        print(f"  [!] {len(crashed)} files crash pe_feature_dump; skipped (listed in {CRASH_LOG})", flush=True)
    return rows, names, paths


def retry_crashed_files(args):
    """--retry-crashes: extract only the files listed in pe_feature_dump_crashes.txt, with the
    current pe_feature_dump build (after an emulator fix), into `chunk_pe_retry_<label>.joblib`.
    The existing chunks are kept as they are, so no full re-extraction is needed. Files that
    still crash are written back to the crash list; the others leave it."""
    if not os.path.isfile(CRASH_LOG):
        print(f"[*] --retry-crashes: {CRASH_LOG} does not exist, nothing to retry.")
        return
    with open(CRASH_LOG, encoding="utf-8") as fh:
        listed = list(dict.fromkeys(line.strip() for line in fh if line.strip()))
    missing = [f for f in listed if not os.path.isfile(f)]
    retry = [f for f in listed if os.path.isfile(f)]
    print(f"[*] --retry-crashes: {len(retry)} files to retry ({len(missing)} listed files no longer exist)")
    if not retry:
        return
    # Labels come from the same dataset lists the chunks were built from.
    mal_files, ben_files = dataset_paths.collect(args, "windows", max_per_class=args.max_samples_per_class)
    mal_set = {os.path.normcase(os.path.abspath(f)) for f in mal_files}
    ben_set = {os.path.normcase(os.path.abspath(f)) for f in ben_files}
    by_label = {"malicious": [], "benign": []}
    unlabeled = []
    for f in retry:
        key = os.path.normcase(os.path.abspath(f))
        if key in mal_set:
            by_label["malicious"].append(f)
        elif key in ben_set:
            by_label["benign"].append(f)
        else:
            unlabeled.append(f)
    if unlabeled:
        print(f"  [!] {len(unlabeled)} crashed files are in no dataset folder any more; left in the crash list")

    # The retried files leave the crash list; collect_features_v2 appends those that still crash.
    with open(CRASH_LOG, "w", encoding="utf-8") as fh:
        fh.write("".join(f + "\n" for f in unlabeled))

    os.makedirs(args.chunk_dir, exist_ok=True)
    manifest = dataset_paths.ChunkManifest(args.chunk_dir)
    for label, label_val in (("malicious", 1), ("benign", 0)):
        files = by_label[label]
        if not files:
            continue
        rows, names, paths = collect_features_v2(files, args.chunk_dir)
        print(f"  [+] {label}: {len(rows)} of {len(files)} crashed files now extract")
        if not rows:
            continue
        chunk_path = os.path.join(args.chunk_dir, f"chunk_pe_retry_{label}.joblib")
        X = np.array(rows, dtype=np.float32)
        done = list(files)
        if os.path.isfile(chunk_path):
            # Rows from an earlier retry stay; load_chunks drops exact duplicates.
            old = joblib.load(chunk_path)
            validate_v2_chunk(old, chunk_path)
            if list(old["names"]) == list(names):
                X = np.vstack([old["X"], X])
                paths = list(old.get("paths", [""] * len(old["X"]))) + list(paths)
        data = {"X": X, "y": np.full(len(X), label_val, dtype=np.int32), "names": names, "paths": paths}
        joblib.dump(data, chunk_path, compress=3)
        # `chunk_pe_retry_*` is loaded with the other chunks and is outside the
        # `chunk_pe_<label>_` prefix, so a normal extraction never forgets it.
        manifest.record(chunk_path, done)
        print(f"  [+] Saved {chunk_path}: {len(X)} rows")


def collect_features_batch(file_batch, executor):
    features = []
    futures = [executor.submit(extract_pe_features_from_file, p) for p in file_batch]
    for future in as_completed(futures):
        try:
            res = future.result()
            if res is not None:
                features.append(res)
        except Exception:
            pass
    return features


def extract_chunks_to_disk(file_list, executor, label_name, label_val, chunk_dir, chunk_size, features="v1"):
    os.makedirs(chunk_dir, exist_ok=True)
    total_files = len(file_list)
    print(f"[*] Extracting {label_name} PEs ({total_files} files) into chunks of {chunk_size} to {chunk_dir}...")
    manifest = dataset_paths.ChunkManifest(chunk_dir)
    prefix = f"chunk_pe_{label_name.lower()}_"
    names = []

    chunk_idx = 0
    total_valid = 0

    # v2: a chunk also depends on the pe_feature_dump build (its emulator / extractor).
    tool = []
    if features == "v2" and os.path.isfile(PE_DUMP_EXE):
        st = os.stat(PE_DUMP_EXE)
        tool = [f"pe_feature_dump size={st.st_size} mtime={int(st.st_mtime)}"]

    for i in range(0, total_files, chunk_size):
        chunk_files = file_list[i:i + chunk_size]
        chunk_path = os.path.join(chunk_dir, f"{prefix}{chunk_idx:04d}.joblib")
        names.append(os.path.basename(chunk_path))

        # Reused only when built from exactly these files (folders added or changed -> rebuilt)
        # and, for v2, by the same pe_feature_dump build.
        if manifest.is_current(chunk_path, chunk_files + tool):
            print(f"  [>] Chunk {chunk_idx:04d} already exists on disk for the same files, skipping.")
            chunk_idx += 1
            continue

        names_v2 = paths_v2 = None
        if features == "v2":
            feats, names_v2, paths_v2 = collect_features_v2(chunk_files, chunk_dir)
        else:
            feats = collect_features_batch(chunk_files, executor)
        if feats:
            X_chunk = np.array(feats, dtype=np.float32)
            y_chunk = np.full(len(feats), label_val, dtype=np.int32)
            data = {"X": X_chunk, "y": y_chunk}
            if names_v2:
                data["names"] = names_v2
            if paths_v2:
                data["paths"] = paths_v2  # find_pe_label_noise.py traces a row to its file
            joblib.dump(data, chunk_path, compress=3)
            manifest.record(chunk_path, chunk_files + tool)
            total_valid += len(feats)
            print(f"  [+] Saved {chunk_path}: {len(feats)} valid samples (Processed "
                  f"{min(i + chunk_size, total_files)}/{total_files})")
        else:
            print(f"  [-] Chunk {chunk_idx:04d} had 0 valid PE files.")
            names.pop()

        del feats
        import gc
        gc.collect()
        chunk_idx += 1

    manifest.keep_only(prefix, names)
    print(f"[+] Total {label_name} PE samples extracted: {total_valid}")
    return total_valid


# pe_features.rs PeMimicryMetrics::NAMES (shell_ / inner_ at the end of the v2 vector;
# chunks dumped before they existed simply lack them).
PE_MIMICRY_NAMES = ("code_to_import_ratio", "compiler_dissonance_flag",
                    "non_standard_section_entropy_max", "fake_debug_directory_flag")


def read_excluded_rows(path):
    """Row keys (find_pe_label_noise.row_key) listed in `path`; empty without --exclude-rows.
    A relative path is looked up in the current folder, then next to this script (where
    find_pe_label_noise.py writes it). A missing file stops the run: training without the
    exclusions that were asked for would quietly keep the poisoned rows."""
    if not path:
        return set()
    if not os.path.isabs(path) and not os.path.isfile(path) and os.path.isfile(os.path.join(BASE_DIR, path)):
        path = os.path.join(BASE_DIR, path)
    if not os.path.isfile(path):
        sys.exit(f"--exclude-rows: {path} not found (also looked in {BASE_DIR}). It is written by "
                 f"find_pe_label_noise.py: run `python find_pe_label_noise.py --chunk-dir <the same chunk dir>`, "
                 f"review it, then train again; or leave out --exclude-rows")
    print(f"[*] --exclude-rows: reading {path}")
    with open(path, encoding="utf-8") as fh:
        return {line.split("#", 1)[0].strip() for line in fh if line.split("#", 1)[0].strip()}


def drop_excluded(X, excluded):
    if not excluded or not len(X):
        return X
    import hashlib
    keep = [hashlib.sha1(np.ascontiguousarray(r, dtype=np.float32).tobytes()).hexdigest()[:20] not in excluded
            for r in X]
    return X[np.array(keep, dtype=bool)]


def _in_fp_dirs(path, fp_dirs):
    parts = [p.lower() for p in os.path.normpath(path).split(os.sep)]
    return any(d in parts for d in fp_dirs)


SIZE_FEATURES = ['shell_sz_file_log', 'shell_sz_code_share', 'shell_sz_data_share',
                 'shell_sz_image_file_ratio', 'shell_sz_code_per_section', 'shell_sz_headers_share']


def validate_v2_names(names, source):
    if (len(names) != PE_V2_FEATURE_COUNT or list(names[179:]) != SIZE_FEATURES
            or any(n.startswith('shell_emu_') for n in names)):
        raise ValueError(f'{source}: expected the 185-column PE v2 layout, got {len(names)} columns. '
                         'Rebuild pe_feature_dump and run --features v2 --extract-only.')


def validate_v2_chunk(data, source):
    validate_v2_names(data.get('names', []), source)
    if data['X'].shape != (len(data['y']), PE_V2_FEATURE_COUNT):
        raise ValueError(f'{source}: inconsistent PE v2 chunk dimensions: {data["X"].shape}')


def load_chunks(chunk_dir, balance=False, max_benign_ratio=0.0, exclude_rows=None, fp_dirs=(), v2=False):
    """Load every feature chunk. By default ALL samples are used (benign > malicious is
    fine and lowers false positives); `balance` restores the old 50/50 undersampling.
    Exact duplicate feature rows are removed, and rows that occur in BOTH classes
    (label noise) are dropped, as are the rows listed in `exclude_rows` (reviewed
    label noise from find_pe_label_noise.py). Returns (X, y, fp): `fp` marks the benign
    rows whose file is in one of `fp_dirs` (collected false positives, weighted in training)."""
    fp_dirs = [d.strip().lower() for d in fp_dirs if d.strip()]
    fp_keys = set()
    import glob
    chunk_files = dataset_paths.ChunkManifest(chunk_dir).chunk_files(
        chunk_dir, "chunk_pe_", glob.glob(os.path.join(chunk_dir, "chunk_pe_*.joblib")))
    if not chunk_files:
        raise RuntimeError(f"No PE chunk files found in {chunk_dir}")

    print(f"[*] Found {len(chunk_files)} chunk files in {chunk_dir}.")
    global TRAIN_FEATURE_NAMES
    TRAIN_FEATURE_NAMES = list(FEATURE_NAMES)
    X_mal_list, X_ben_list = [], []
    for cf in chunk_files:
        data = joblib.load(cf)
        if v2:
            validate_v2_chunk(data, cf)
        if len(data["y"]) == 0:
            continue
        if "names" in data:
            if TRAIN_FEATURE_NAMES != list(FEATURE_NAMES) and TRAIN_FEATURE_NAMES != list(data["names"]):
                raise RuntimeError(f"{cf}: other feature names than the earlier chunks (rebuild {chunk_dir})")
            TRAIN_FEATURE_NAMES = list(data["names"])
        data_X = data["X"]
        (X_mal_list if data["y"][0] == 1 else X_ben_list).append(data_X)
        paths = data.get("paths")
        if fp_dirs and data["y"][0] == 0 and paths is not None and len(paths) == len(data_X):
            fp_keys.update(data_X[i].tobytes() for i, p in enumerate(paths) if _in_fp_dirs(p, fp_dirs))
    if not X_mal_list or not X_ben_list:
        raise RuntimeError(f"Need both Malicious and Benign chunks in {chunk_dir} to train!")

    X_mal = np.unique(np.vstack(X_mal_list), axis=0)
    X_ben = np.unique(np.vstack(X_ben_list), axis=0)
    del X_mal_list, X_ben_list
    excluded = read_excluded_rows(exclude_rows)
    if excluded:
        n_mal, n_ben = len(X_mal), len(X_ben)
        X_mal, X_ben = drop_excluded(X_mal, excluded), drop_excluded(X_ben, excluded)
        print(f"[*] --exclude-rows: left out {n_mal - len(X_mal)} malicious and {n_ben - len(X_ben)} benign rows "
              f"({len(excluded)} keys listed)")

    # Same feature vector labelled both ways: the model cannot learn it, drop from both.
    mal_keys = {r.tobytes() for r in X_mal}
    both = {r.tobytes() for r in X_ben} & mal_keys
    if both:
        X_mal = np.array([r for r in X_mal if r.tobytes() not in both])
        X_ben = np.array([r for r in X_ben if r.tobytes() not in both])
    print(f"[*] After dedup: {len(X_mal)} Malicious, {len(X_ben)} Benign ({len(both)} conflicting rows dropped)")
    fp_ben = np.array([r.tobytes() in fp_keys for r in X_ben], dtype=bool)
    if fp_dirs:
        print(f"[*] {int(fp_ben.sum())} benign rows from the collected false positives ({', '.join(fp_dirs)})")

    rng = np.random.default_rng(42)
    if balance:
        n = min(len(X_mal), len(X_ben))
        X_mal = X_mal[rng.choice(len(X_mal), n, replace=False)]
        pick = rng.choice(len(X_ben), n, replace=False)
        X_ben, fp_ben = X_ben[pick], fp_ben[pick]
        print(f"[*] --balance: undersampled to {n} each (50/50)")
    elif max_benign_ratio > 0 and len(X_ben) > max_benign_ratio * len(X_mal):
        n = int(max_benign_ratio * len(X_mal))
        pick = rng.choice(len(X_ben), n, replace=False)
        X_ben, fp_ben = X_ben[pick], fp_ben[pick]
        print(f"[*] --max-benign-ratio {max_benign_ratio}: benign capped at {n}")

    X = np.vstack([X_mal, X_ben])
    y = np.array([1] * len(X_mal) + [0] * len(X_ben), dtype=np.int32)
    fp = np.concatenate([np.zeros(len(X_mal), dtype=bool), fp_ben])
    print(f"[+] Dataset: {len(X)} samples ({len(X_mal)} Malicious, {len(X_ben)} Benign, ratio "
          f"1:{len(X_ben) / max(len(X_mal), 1):.2f})")
    return X, y, fp


def required_threshold(benign, fpr):
    # >= flags ties. Step one representable score above the first excluded row.
    if not len(benign) or not np.isfinite(benign).all():
        raise ValueError("Expected finite benign scores")
    i = len(benign) - 1 - math.floor(len(benign) * fpr)
    return float(np.nextafter(np.partition(benign, i)[i], benign.dtype.type(np.inf)))


def recall_at_fpr_table(y_true, prob, fprs=(0.0, 1e-5, 1e-4, 1e-3, 5e-3, 1e-2)):
    """Recall at fixed false-positive rates: the honest way to read a detection model.

    A single threshold hides where the curve actually flattens. The threshold for each row is
    chosen on test for descriptive ROC analysis only, never for deployment.
    """
    ben = np.sort(prob[y_true == 0])
    mal = prob[y_true == 1]
    n_ben = len(ben)
    if n_ben == 0 or len(mal) == 0:
        return
    print(f"  Test ROC only (uncapped); benign={n_ben}, malicious={len(mal)}, one FP={1/n_ben:.8g}")
    print(f"  Zero FP: nominal 95% upper bound (independent rows)={-math.expm1(math.log(.05)/n_ben):.8g}")
    print("      FPR target        thr     recall    FP   FP per 1M benign")
    for fpr in fprs:
        thr = required_threshold(ben, fpr)
        rec = float((mal >= thr).mean()) * 100.0
        fp = int((prob[y_true == 0] >= thr).sum())
        print(f"      {fpr * 100:9.5f}%  {thr:.10g}  {rec:7.2f}%  {fp:5d}  {fp / n_ben * 1e6:10.1f}")


def group_split_masks(X, y, n_clusters):
    """Cluster-disjoint 70 / 15 / 15 masks.

    Use scaled distances only for grouping. A cluster is a proxy, not a family ID.
    """
    from sklearn.cluster import MiniBatchKMeans
    k = max(2, min(int(n_clusters), len(y) // 20))
    from sklearn.preprocessing import StandardScaler
    scaled = StandardScaler().fit_transform(X)
    cl = MiniBatchKMeans(n_clusters=k, random_state=42, batch_size=4096, n_init=3).fit_predict(scaled)
    return assign_clusters(cl, y), cl


def assign_clusters(cl, y):
    # Largest groups first; minimise squared error in the two class fractions.
    counts = np.bincount(2 * cl + y, minlength=2 * (int(cl.max()) + 1)).reshape(-1, 2)
    if np.any((counts > 0).sum(axis=0) < 3):
        raise ValueError("Need >=3 distinct clusters per class")
    shares = counts / counts.sum(axis=0)
    remaining = np.array([[.70, .70], [.15, .15], [.15, .15]])
    owner = np.empty(len(counts), dtype=np.int8)
    for i in np.argsort(-shares.max(axis=1)):
        side = np.argmax(remaining @ shares[i])
        owner[i] = side
        remaining[side] -= shares[i]
    masks = tuple(owner[cl] == i for i in range(3))
    if any(len(np.unique(y[m])) != 2 for m in masks):
        raise ValueError("Cluster split left a partition without both labels")
    return masks


def report(name, y_true, prob, thr):
    pred = (prob >= thr).astype(int)
    cm = confusion_matrix(y_true, pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) * 100.0 if (fp + tn) else 0.0
    rec = tp / (tp + fn) * 100.0 if (tp + fn) else 0.0
    print(f"  {name:<28} thr={thr:.10g}  Recall={rec:6.2f}%  FPR={fpr:7.5f}%  (TP={tp} FN={fn} TN={tn} FP={fp})")


def fit_model(X_train, y_train, w_train, X_val, y_val, target_fpr):
    def low_fpr_recall(labels, scores):
        cut = required_threshold(scores[labels == 0], target_fpr)
        return 'recall_at_target', float((scores[labels == 1] >= cut).mean()), True

    clf = lgb.LGBMClassifier(
        n_estimators=500, learning_rate=0.03, num_leaves=127, max_depth=10,
        min_child_samples=50, subsample=0.85, subsample_freq=1, colsample_bytree=0.85,
        random_state=42, n_jobs=-1, metric='None')
    clf.fit(X_train, y_train, sample_weight=w_train, eval_set=[(X_val, y_val)],
            eval_metric=low_fpr_recall, callbacks=[lgb.early_stopping(100, first_metric_only=True)])
    val_ben = clf.predict_proba(X_val[y_val == 0])[:, 1].astype(np.float32)
    required = required_threshold(val_ben, target_fpr)
    thr = min(max(required, 0.5), 0.9999)
    print(f'Validation benign={len(val_ben)}, required={required:.10g}, cap reached={thr == 0.9999}, '
          f'actual validation FPR={(val_ben >= np.float32(thr)).mean():.8g}')
    return clf, thr


def evaluate(clf, X_test, y_test, thr, target_fpr):
    scores = clf.predict_proba(X_test)[:, 1].astype(np.float32)
    raw = clf.predict(X_test, raw_score=True)
    bmax = raw[y_test == 0].max()
    print(f"Benign max={scores[y_test == 0].max():.10g} logit={bmax:.6f}")
    for p in (1, 10):
        q = np.percentile(raw[y_test == 1], p)
        print(f"Malware p{p:02}={np.percentile(scores[y_test == 1], p):.10g} logit={q:.6f} "
              f"margin (malware - benign max)={q-bmax:+.6f}")
    report('fixed', y_test, scores, 0.999)
    report('engine ceiling', y_test, scores, 0.9999)
    report(f'calibrated (target FPR {target_fpr * 100:.5f}%)', y_test, scores, thr)
    recall_at_fpr_table(y_test, scores)
    return scores


def export_pe_onnx(clf, path):
    import onnx
    initial_type = [('float_input', FloatTensorType([None, getattr(clf, 'booster_', clf).num_feature()]))]
    model = onnxmltools.convert_lightgbm(clf, initial_types=initial_type, target_opset=14)
    graph = model.graph
    # Match the BIN's float32 <= semantics. Follow ONNX child IDs because the
    # converter numbers nodes differently from LightGBM's split_index.
    ensemble = next(n for n in graph.node if n.op_type == 'TreeEnsembleClassifier')
    attrs = {a.name: a for a in ensemble.attribute}
    offsets = {(tid, nid): i for i, (tid, nid) in enumerate(zip(
        attrs['nodes_treeids'].ints, attrs['nodes_nodeids'].ints))}
    for tid, tree in enumerate(getattr(clf, 'booster_', clf).dump_model()['tree_info']):
        stack = [(0, tree['tree_structure'])]
        while stack:
            nid, node = stack.pop()
            if 'leaf_value' in node:
                continue
            pos = offsets[tid, nid]
            if (attrs['nodes_modes'].strings[pos] != b'BRANCH_LEQ' or
                    attrs['nodes_featureids'].ints[pos] != node['split_feature']):
                raise ValueError('ONNX tree layout differs from LightGBM')
            attrs['nodes_values'].floats[pos] = split_cutoff(node['threshold'])
            stack.append((attrs['nodes_truenodeids'].ints[pos], node['left_child']))
            stack.append((attrs['nodes_falsenodeids'].ints[pos], node['right_child']))
    graph.output[0].type.tensor_type.shape.dim[0].dim_param = 'batch'
    onnx.checker.check_model(model)
    onnx.save(model, path)


def main():
    args = parse_args()
    print("=" * 65)
    print(" HydraDragon Antivirus - High Precision PE LightGBM Trainer ")
    print(" (Out-of-Core Low RAM Chunked Engine) ")
    print("=" * 65)

    if args.retry_crashes:
        if args.features != "v2":
            sys.exit("--retry-crashes needs --features v2 (the crash list comes from pe_feature_dump)")
        retry_crashed_files(args)
    elif not args.train_only:
        print("[*] Discovering PE files...")
        mal_files, ben_files = dataset_paths.collect(args, "windows", max_per_class=args.max_samples_per_class)
        print(f"[+] Discovered {len(mal_files)} malicious PEs and {len(ben_files)} benign PEs.")

        with ProcessPoolExecutor(max_workers=args.workers) as executor:
            extract_chunks_to_disk(mal_files, executor, "MALICIOUS", 1, args.chunk_dir, args.chunk_size, args.features)
            extract_chunks_to_disk(ben_files, executor, "BENIGN", 0, args.chunk_dir, args.chunk_size, args.features)

    if args.extract_only:
        print("[+] Feature extraction finished. Exiting as --extract-only was specified.")
        return

    X, y, fp = load_chunks(args.chunk_dir, balance=args.balance, max_benign_ratio=args.max_benign_ratio,
                           exclude_rows=args.exclude_rows, fp_dirs=args.fp_dirs.split(","), v2=args.features == 'v2')
    weight = np.where(fp, args.fp_weight, 1.0)

    # 70 % train, 15 % validation (threshold), 15 % test (final numbers).
    if args.group_split == "cluster":
        # Group on shared columns so identical baseline vectors stay together.
        (tr_m, va_m, te_m), clusters = group_split_masks(X[:, :-6] if args.compare_size else X, y, args.group_clusters)
        split_name = f"cluster-disjoint ({len(np.unique(clusters))} clusters)"
    else:
        idx = np.arange(len(y))
        i_tr, i_rest = train_test_split(idx, test_size=0.30, random_state=42, stratify=y)
        i_va, i_te = train_test_split(i_rest, test_size=0.50, random_state=42, stratify=y[i_rest])
        tr_m = np.zeros(len(y), bool); va_m = np.zeros(len(y), bool); te_m = np.zeros(len(y), bool)
        tr_m[i_tr] = True; va_m[i_va] = True; te_m[i_te] = True
        split_name = "random row split (siblings may leak across sides -> optimistic)"
    X_train, y_train, w_train, fp_train = X[tr_m], y[tr_m], weight[tr_m], fp[tr_m]
    X_val, y_val, fp_val = X[va_m], y[va_m], fp[va_m]
    X_test, y_test, fp_test = X[te_m], y[te_m], fp[te_m]
    print(f"[*] Split: {split_name}")
    if fp.any():
        print(f"[*] Collected false positives: {int(fp_train.sum())} train (weight {args.fp_weight:g}), "
              f"{int(fp_val.sum())} validation, {int(fp_test.sum())} test")
    print(f"[*] Train: {len(X_train)} | Validation: {len(X_val)} | Test: {len(X_test)}")

    if args.compare_size:
        print('[*] Baseline: 179 columns')
        baseline, base_thr = fit_model(X_train[:, :-6], y_train, w_train, X_val[:, :-6], y_val, args.target_fpr)
        base_scores = evaluate(baseline, X_test[:, :-6], y_test, base_thr, args.target_fpr)
    print(f'[*] Full model: {X.shape[1]} columns')
    clf, thr = fit_model(X_train, y_train, w_train, X_val, y_val, args.target_fpr)
    prob_test = evaluate(clf, X_test, y_test, thr, args.target_fpr)
    if fp_test.any():
        fp_scores = prob_test[fp_test]
        print(f"  collected false positives in test: {int((fp_scores >= 0.95).sum())}/{len(fp_scores)} at 0.95, "
              f"{int((fp_scores >= thr).sum())}/{len(fp_scores)} at {thr:.4f} (max score {fp_scores.max():.4f})")
    print(f"\n[!] PE threshold: {thr:.10g}")
    print("=" * 89)

    print(f"[*] Converting LightGBM model to ONNX: {args.output_onnx}...")
    export_pe_onnx(clf, args.output_onnx)
    print(f"[+] ONNX model successfully saved to {args.output_onnx}!")

    print(f"[*] Exporting standard binary tree bundle: {args.output_bin}...")
    export_standard_tree_bundle(clf, args.output_bin)
    stem = os.path.splitext(args.output_bin)[0]
    with open(stem + "_threshold.json", "w") as f:
        json.dump({"pe_tree_threshold": thr, "target_fpr": args.target_fpr,
                   "features": args.features, "columns": X.shape[1], "split": args.group_split,
                   "best_iteration": clf.best_iteration_, "feature_indices": list(range(X.shape[1]))}, f)
    if args.group_split == 'cluster':
        np.savez_compressed(stem + '_evaluation.npz', clusters=clusters, train=tr_m, validation=va_m,
                            test=te_m, labels=y, test_scores=prob_test, names=TRAIN_FEATURE_NAMES,
                            **({'baseline_scores': base_scores, 'baseline_threshold': base_thr} if args.compare_size else {}))

    if args.no_sync:
        print(f"[*] --no-sync: {args.output_bin} not copied into the engine model folders")
        return
    repo_root = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    for models_dir in [os.path.join(repo_root, "OpenEDR", "openedr_static", "models"),
                       os.path.join(repo_root, "OpenMalwareScannerPortable", "models")]:
        if os.path.isdir(models_dir):
            dest = os.path.join(models_dir, "pe_trees.bin")
            shutil.copy2(args.output_bin, dest)
            print(f"[+] Successfully synced tree model to engine: {dest}")


if __name__ == "__main__":
    main()

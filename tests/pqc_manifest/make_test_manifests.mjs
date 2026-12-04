// Writes two canonical UNSIGNED manifests with loopback urls for the PQC test
// flavor's end-to-end case (run_tests.bat signs them with
// v2_mvp/helpers/hybrid_sign.mjs --key/--registry/--test-urls loopback).
//   node make_test_manifests.mjs <out dir>
import { writeFileSync } from "node:fs";
import path from "node:path";

const out = process.argv[2];
if (!out) { console.error("usage: node make_test_manifests.mjs <out dir>"); process.exit(2); }
writeFileSync(path.join(out, "admin.json"), JSON.stringify({
  version: "0.1.1-alpha.9", channel: "alpha", url: "http://127.0.0.1:50000/package.zip",
  sha256: "de78b0f4507c6b22a31be7a2f247e43521893e8a5ec66c24d68457682270031e", size: 1234,
  minimumClientVersion: "0.9.0", withdrawn: ["0.1.1-alpha.10"],
}), "latin1");
writeFileSync(path.join(out, "client.json"), JSON.stringify({
  version: "0.9.99", url: "http://127.0.0.1:50000/virule-client.exe",
  sha256: "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff", size: 4321,
  service_url: "http://127.0.0.1:50000/ViruleService.exe",
  service_sha256: "aa223344556677889900aabbccddeeff11223344556677889900aabbccddeeff", service_size: 99,
}), "latin1");

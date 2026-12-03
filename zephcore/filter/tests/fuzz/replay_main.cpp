/*
 * SPDX-License-Identifier: MIT
 * Replay driver for compilers without libFuzzer: runs each file given, and each file in each directory given,
 * through LLVMFuzzerTestOneInput once. Exit 0 when every input ran; a failed check aborts.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

namespace fs = std::filesystem;

static void runFile(const fs::path &p)
{
	std::ifstream in(p, std::ios::binary);
	const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
	LLVMFuzzerTestOneInput(bytes.empty() ? NULL : bytes.data(), bytes.size());
}

int main(int argc, char **argv)
{
	size_t n = 0;
	for (int i = 1; i < argc; i++) {
		const fs::path arg(argv[i]);
		std::vector<fs::path> files;
		if (fs::is_directory(arg)) {
			for (const auto &e : fs::directory_iterator(arg)) {
				if (e.is_regular_file()) files.push_back(e.path());
			}
			std::sort(files.begin(), files.end());
		} else {
			files.push_back(arg);
		}
		for (const fs::path &f : files) {
			runFile(f);
			n++;
		}
	}
	printf("ran %zu inputs\n", n);
	return 0;
}

/*
 * SPDX-License-Identifier: MIT
 * Test helpers: in-memory FilterReader/FilterWriter with fault injection, and save/load of a PacketFilter
 * through them.
 */

#pragma once

#include "test.h"

#include <stdint.h>
#include <string.h>
#include <vector>

#include "FilterCodec.h"
#include "PacketFilter.h"

namespace filter_test {

/* Reads `data`. truncate_at: the data ends after that many bytes. fail_after: reads stop returning bytes
 * once that many have been returned (a read crossing it returns the bytes before it). */
class MemReader : public FilterReader {
public:
	explicit MemReader(const std::vector<uint8_t> &data) : _data(data) {}

	size_t truncate_at = SIZE_MAX;
	size_t fail_after = SIZE_MAX;
	size_t reads = 0;

	size_t read(uint8_t *buf, size_t len) override
	{
		reads++;
		size_t end = _data.size() < truncate_at ? _data.size() : truncate_at;
		if (end > fail_after) end = fail_after;
		if (_pos >= end) return 0;
		size_t n = end - _pos < len ? end - _pos : len;
		memcpy(buf, _data.data() + _pos, n);
		_pos += n;
		return n;
	}

	size_t position() const { return _pos; }

private:
	const std::vector<uint8_t> &_data;
	size_t _pos = 0;
};

/* Appends to `bytes`. fail_after: a write that would take the total past that many bytes appends only
 * the bytes up to it and returns false; every later write returns false. */
class MemWriter : public FilterWriter {
public:
	std::vector<uint8_t> bytes;
	size_t fail_after = SIZE_MAX;
	size_t writes = 0;

	bool write(const uint8_t *buf, size_t len) override
	{
		writes++;
		if (_failed) return false;
		if (bytes.size() + len > fail_after) {
			bytes.insert(bytes.end(), buf, buf + (fail_after - bytes.size()));
			_failed = true;
			return false;
		}
		bytes.insert(bytes.end(), buf, buf + len);
		return true;
	}

private:
	bool _failed = false;
};

/* save() into a fresh MemWriter; the save must succeed. */
inline std::vector<uint8_t> saveBytes(const PacketFilter &f)
{
	MemWriter w;
	CHECK(f.save(w));
	return w.bytes;
}

inline FilterLoadResult loadBytes(PacketFilter &f, const std::vector<uint8_t> &bytes)
{
	MemReader r(bytes);
	return f.load(r);
}

inline FilterLoadResult loadBytes(PacketFilter &f, const uint8_t *data, size_t len)
{
	std::vector<uint8_t> bytes(data, data + len);
	return loadBytes(f, bytes);
}

}

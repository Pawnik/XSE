#include "xse/ntfs_reader.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <cwctype>

namespace xse {
namespace {

uint16_t U16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (uint16_t(p[1]) << 8));
}

uint32_t U32(const uint8_t* p) {
    return uint32_t(p[0]) |
           (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) |
           (uint32_t(p[3]) << 24);
}

uint64_t U64(const uint8_t* p) {
    return uint64_t(U32(p)) | (uint64_t(U32(p + 4)) << 32);
}

bool Range(size_t size, size_t offset, size_t length) {
    return offset <= size && length <= size - offset;
}

bool EqualInsensitive(const std::wstring& a, const std::wstring& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (std::towlower(a[i]) != std::towlower(b[i]))
            return false;
    return true;
}

}

bool NtfsReader::ReadVolume(
    uint64_t offset, uint64_t size,
    std::vector<uint8_t>& output,
    std::string& error
) const {
    if (!reader_) {
        error = "NTFS volume reader is not initialized";
        return false;
    }
    return reader_(offset, size, output, error);
}

bool NtfsReader::Open(ReadCallback reader, std::string& error) {
    reader_ = std::move(reader);
    if (!reader_) {
        error = "Missing NTFS read callback";
        return false;
    }

    std::vector<uint8_t> boot;
    if (!ReadVolume(0, 512, boot, error)) return false;
    if (boot.size() < 512 || std::memcmp(boot.data() + 3, "NTFS    ", 8) != 0) {
        error = "The virtual drive does not contain an NTFS boot sector";
        return false;
    }

    bytesPerSector_ = U16(boot.data() + 11);
    sectorsPerCluster_ = boot[13];
    totalSectors_ = U64(boot.data() + 40);
    mftCluster_ = U64(boot.data() + 48);

    if (bytesPerSector_ < 512 || bytesPerSector_ > 4096 ||
        (bytesPerSector_ & (bytesPerSector_ - 1)) != 0 ||
        sectorsPerCluster_ == 0 ||
        (sectorsPerCluster_ & (sectorsPerCluster_ - 1)) != 0) {
        error = "Invalid NTFS geometry";
        return false;
    }

    const uint64_t clusterSize =
        uint64_t(bytesPerSector_) * sectorsPerCluster_;
    if (clusterSize > 2 * 1024 * 1024) {
        error = "Unsupported NTFS cluster size";
        return false;
    }
    clusterSize_ = static_cast<uint32_t>(clusterSize);

    const int8_t encodedRecordSize = static_cast<int8_t>(boot[64]);
    if (encodedRecordSize > 0) {
        recordSize_ = uint32_t(encodedRecordSize) * clusterSize_;
    } else {
        const int exponent = -int(encodedRecordSize);
        if (exponent < 9 || exponent > 16) {
            error = "Invalid NTFS MFT record size";
            return false;
        }
        recordSize_ = 1u << exponent;
    }

    if (recordSize_ < 512 || recordSize_ > 65536) {
        error = "Unsupported NTFS MFT record size";
        return false;
    }

    if (totalSectors_ == 0 || mftCluster_ == 0) {
        error = "NTFS volume geometry is incomplete";
        return false;
    }

    std::vector<uint8_t> firstRecord;
    const uint64_t mftOffset = mftCluster_ * clusterSize_;
    if (!ReadVolume(mftOffset, recordSize_, firstRecord, error))
        return false;

    if (!ApplyFixups(firstRecord, error)) return false;
    if (firstRecord.size() < 48 ||
        std::memcmp(firstRecord.data(), "FILE", 4) != 0) {
        error = "Invalid NTFS $MFT record";
        return false;
    }

    if (!ParseDataStream(firstRecord, mftStream_, error))
        return false;
    if (mftStream_.resident || mftStream_.runs.empty()) {
        error = "Unsupported resident or empty $MFT data stream";
        return false;
    }

    mftRecordCount_ = mftStream_.dataSize / recordSize_;
    if (mftRecordCount_ == 0) {
        error = "NTFS $MFT contains no records";
        return false;
    }

    return true;
}

bool NtfsReader::ApplyFixups(
    std::vector<uint8_t>& record, std::string& error
) const {
    if (record.size() < 8 || std::memcmp(record.data(), "FILE", 4) != 0) {
        error = "Invalid FILE record signature";
        return false;
    }

    const uint16_t usaOffset = U16(record.data() + 4);
    const uint16_t usaCount = U16(record.data() + 6);

    if (usaCount < 2 ||
        !Range(record.size(), usaOffset, size_t(usaCount) * 2)) {
        error = "Invalid NTFS update sequence array";
        return false;
    }

    const uint16_t sequence = U16(record.data() + usaOffset);
    const size_t sectorSize = bytesPerSector_;

    for (uint16_t i = 1; i < usaCount; ++i) {
        const size_t end = size_t(i) * sectorSize;
        if (end < 2 || end > record.size()) {
            error = "NTFS fixup sector outside record";
            return false;
        }
        if (U16(record.data() + end - 2) != sequence) {
            error = "NTFS update sequence mismatch";
            return false;
        }
        record[end - 2] = record[usaOffset + i * 2];
        record[end - 1] = record[usaOffset + i * 2 + 1];
    }
    return true;
}

bool NtfsReader::DecodeRunlist(
    const uint8_t* data, size_t length,
    std::vector<Run>& runs, std::string& error
) const {
    runs.clear();
    size_t pos = 0;
    int64_t currentLcn = 0;

    while (pos < length) {
        const uint8_t header = data[pos++];
        if (header == 0) return true;

        const uint8_t lengthBytes = header & 0x0F;
        const uint8_t offsetBytes = header >> 4;

        if (lengthBytes == 0 || lengthBytes > 8 ||
            offsetBytes > 8 ||
            pos + lengthBytes + offsetBytes > length) {
            error = "Malformed NTFS data run";
            return false;
        }

        uint64_t clusters = 0;
        for (uint8_t i = 0; i < lengthBytes; ++i)
            clusters |= uint64_t(data[pos++]) << (i * 8);

        if (clusters == 0) {
            error = "Zero-length NTFS data run";
            return false;
        }

        if (offsetBytes == 0) {
            runs.push_back({std::numeric_limits<uint64_t>::max(), clusters});
            continue;
        }

        int64_t delta = 0;
        for (uint8_t i = 0; i < offsetBytes; ++i)
            delta |= int64_t(data[pos++]) << (i * 8);

        const uint8_t signByte = data[pos - 1];
        if (signByte & 0x80) {
            const unsigned bits = unsigned(offsetBytes) * 8;
            if (bits < 64) delta |= -(int64_t(1) << bits);
        }

        currentLcn += delta;
        if (currentLcn < 0) {
            error = "Invalid negative NTFS cluster address";
            return false;
        }

        runs.push_back({
            static_cast<uint64_t>(currentLcn), clusters
        });
    }

    return true;
}

bool NtfsReader::ParseDataStream(
    const std::vector<uint8_t>& record,
    DataStream& stream,
    std::string& error
) const {
    stream = {};

    if (record.size() < 48) {
        error = "Truncated NTFS record";
        return false;
    }

    const uint16_t firstAttribute = U16(record.data() + 20);
    const uint32_t usedSize = U32(record.data() + 24);

    if (firstAttribute >= record.size() ||
        usedSize > record.size() || usedSize < firstAttribute) {
        error = "Invalid NTFS attribute table";
        return false;
    }

    size_t pos = firstAttribute;
    while (pos + 8 <= usedSize) {
        const uint32_t type = U32(record.data() + pos);
        if (type == 0xFFFFFFFF) break;

        const uint32_t length = U32(record.data() + pos + 4);
        if (length < 16 || !Range(usedSize, pos, length)) {
            error = "Invalid NTFS attribute length";
            return false;
        }

        const uint8_t nonResident = record[pos + 8];

        if (type == 0x80) {
            if (!nonResident) {
                if (length < 24) {
                    error = "Invalid resident $DATA attribute";
                    return false;
                }

                const uint32_t valueLength = U32(record.data() + pos + 16);
                const uint16_t valueOffset = U16(record.data() + pos + 20);

                if (!Range(length, valueOffset, valueLength)) {
                    error = "Resident $DATA extends beyond attribute";
                    return false;
                }

                stream.resident = true;
                stream.dataSize = valueLength;
                stream.residentData.assign(
                    record.begin() + pos + valueOffset,
                    record.begin() + pos + valueOffset + valueLength
                );
                return true;
            }

            if (length < 64) {
                error = "Invalid non-resident $DATA attribute";
                return false;
            }

            const uint16_t runOffset = U16(record.data() + pos + 32);
            const uint64_t dataSize = U64(record.data() + pos + 48);

            if (runOffset >= length) {
                error = "Invalid NTFS runlist offset";
                return false;
            }

            stream.resident = false;
            stream.dataSize = dataSize;

            if (!DecodeRunlist(
                record.data() + pos + runOffset,
                length - runOffset,
                stream.runs,
                error
            )) return false;

            return true;
        }

        pos += length;
    }

    error = "NTFS record has no unnamed $DATA attribute";
    return false;
}

bool NtfsReader::ReadMftRecord(
    uint64_t recordNumber,
    std::vector<uint8_t>& output,
    std::string& error
) const {
    if (recordNumber >= mftRecordCount_) {
        error = "MFT record number is out of range";
        return false;
    }

    const uint64_t offset = recordNumber * uint64_t(recordSize_);
    uint64_t remaining = recordSize_;
    uint64_t logical = offset;
    output.clear();
    output.reserve(recordSize_);

    uint64_t runLogical = 0;

    for (const Run& run : mftStream_.runs) {
        const uint64_t runBytes = run.clusterCount * uint64_t(clusterSize_);
        if (logical >= runLogical + runBytes) {
            runLogical += runBytes;
            continue;
        }

        const uint64_t inRun = logical > runLogical
            ? logical - runLogical : 0;
        const uint64_t available = runBytes - inRun;
        const uint64_t amount = std::min(remaining, available);

        if (run.startCluster == std::numeric_limits<uint64_t>::max()) {
            error = "Sparse $MFT data run is unsupported";
            return false;
        }

        const uint64_t physical =
            run.startCluster * uint64_t(clusterSize_) + inRun;

        std::vector<uint8_t> chunk;
        if (!ReadVolume(physical, amount, chunk, error))
            return false;
        if (chunk.size() != amount) {
            error = "Short read from NTFS $MFT";
            return false;
        }

        output.insert(output.end(), chunk.begin(), chunk.end());
        logical += amount;
        remaining -= amount;
        runLogical += runBytes;

        if (remaining == 0) break;
    }

    if (remaining != 0) {
        error = "MFT record is outside allocated $MFT runs";
        return false;
    }

    if (!ApplyFixups(output, error)) return false;
    return true;
}

bool NtfsReader::ReadStream(
    const DataStream& stream,
    std::vector<uint8_t>& output,
    std::string& error
) const {
    if (stream.dataSize > std::numeric_limits<size_t>::max()) {
        error = "NTFS file is too large for this process";
        return false;
    }

    output.clear();
    output.reserve(static_cast<size_t>(stream.dataSize));

    if (stream.resident) {
        output = stream.residentData;
        return true;
    }

    uint64_t remaining = stream.dataSize;

    for (const Run& run : stream.runs) {
        if (remaining == 0) break;

        const uint64_t runBytes =
            run.clusterCount * uint64_t(clusterSize_);
        const uint64_t amount = std::min(remaining, runBytes);

        if (run.startCluster == std::numeric_limits<uint64_t>::max()) {
            output.insert(output.end(), static_cast<size_t>(amount), 0);
        } else {
            const uint64_t physical =
                run.startCluster * uint64_t(clusterSize_);

            std::vector<uint8_t> chunk;
            if (!ReadVolume(physical, amount, chunk, error))
                return false;
            if (chunk.size() != amount) {
                error = "Short read from NTFS file data";
                return false;
            }
            output.insert(output.end(), chunk.begin(), chunk.end());
        }

        remaining -= amount;
    }

    if (remaining != 0) {
        error = "NTFS data runlist does not cover the file size";
        return false;
    }

    return true;
}

bool NtfsReader::ReadFile(
    uint64_t recordNumber,
    std::vector<uint8_t>& output,
    std::string& error
) {
    std::vector<uint8_t> record;
    if (!ReadMftRecord(recordNumber, record, error))
        return false;

    DataStream stream;
    if (!ParseDataStream(record, stream, error))
        return false;

    return ReadStream(stream, output, error);
}

bool NtfsReader::Enumerate(
    std::vector<NtfsFile>& files,
    std::string& error
) const {
    files.clear();

    for (uint64_t number = 0; number < mftRecordCount_; ++number) {
        std::vector<uint8_t> record;
        std::string localError;

        if (!ReadMftRecord(number, record, localError))
            continue;

        if (record.size() < 48 ||
            (U16(record.data() + 22) & 1) == 0)
            continue;

        const uint16_t firstAttribute = U16(record.data() + 20);
        const uint32_t usedSize = U32(record.data() + 24);

        if (usedSize > record.size() || firstAttribute >= usedSize)
            continue;

        NtfsFile file;
        file.recordNumber = number;
        file.directory = (U16(record.data() + 22) & 2) != 0;

        size_t pos = firstAttribute;
        while (pos + 8 <= usedSize) {
            const uint32_t type = U32(record.data() + pos);
            if (type == 0xFFFFFFFF) break;

            const uint32_t length = U32(record.data() + pos + 4);
            if (length < 16 || !Range(usedSize, pos, length))
                break;

            if (type == 0x30 && record[pos + 8] == 0 && length >= 90) {
                const uint32_t valueLength = U32(record.data() + pos + 16);
                const uint16_t valueOffset = U16(record.data() + pos + 20);

                if (valueLength >= 66 &&
                    Range(length, valueOffset, valueLength)) {
                    const uint8_t* value =
                        record.data() + pos + valueOffset;

                    file.parentRecord = U64(value) & 0x0000FFFFFFFFFFFFull;
                    file.size = U64(value + 48);

                    const uint8_t nameLength = value[64];
                    const uint8_t nameSpace = value[65];

                    if (nameLength &&
                        Range(valueLength, 66, size_t(nameLength) * 2) &&
                        (nameSpace == 1 || nameSpace == 3)) {
                        file.name.resize(nameLength);
                        for (uint8_t i = 0; i < nameLength; ++i)
                            file.name[i] = static_cast<wchar_t>(
                                U16(value + 66 + i * 2)
                            );
                        break;
                    }
                }
            }

            pos += length;
        }

        if (!file.name.empty())
            files.push_back(std::move(file));
    }

    return true;
}

bool NtfsReader::FindFile(
    const std::wstring& path,
    uint64_t& recordNumber,
    std::string& error
) const {
    std::vector<NtfsFile> files;
    if (!Enumerate(files, error))
        return false;

    std::vector<std::wstring> components;
    std::wstring component;

    for (wchar_t c : path) {
        if (c == L'/' || c == L'\\') {
            if (!component.empty()) {
                components.push_back(std::move(component));
                component.clear();
            }
        } else {
            component.push_back(c);
        }
    }

    if (!component.empty())
        components.push_back(std::move(component));

    if (components.empty()) {
        error = "NTFS path is empty";
        return false;
    }

    uint64_t parent = 5;

    for (const auto& name : components) {
        bool found = false;

        for (const NtfsFile& file : files) {
            if (file.parentRecord == parent &&
                EqualInsensitive(file.name, name)) {
                parent = file.recordNumber;
                found = true;
                break;
            }
        }

        if (!found) {
            error = "NTFS path component not found";
            return false;
        }
    }

    recordNumber = parent;
    return true;
}
bool NtfsReader::ReadFile(
    const std::wstring& path,
    std::vector<uint8_t>& output,
    std::string& error
) {
    uint64_t record = 0;
    if (!FindFile(path, record, error))
        return false;
    return ReadFile(record, output, error);
}

}


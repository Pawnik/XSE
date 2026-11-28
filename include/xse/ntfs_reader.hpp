#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace xse {

struct NtfsFile {
    uint64_t recordNumber = 0;
    uint64_t parentRecord = 0;
    uint64_t size = 0;
    bool directory = false;
    std::wstring name;
};

class NtfsReader {
public:
    using ReadCallback = std::function<bool(
        uint64_t, uint64_t, std::vector<uint8_t>&, std::string&
    )>;

    bool Open(ReadCallback reader, std::string& error);
    bool ReadFile(uint64_t recordNumber,
                  std::vector<uint8_t>& output,
                  std::string& error);
    bool ReadFile(const std::wstring& path,
                  std::vector<uint8_t>& output,
                  std::string& error);
    bool Enumerate(std::vector<NtfsFile>& files,
                   std::string& error) const;

    uint32_t BytesPerSector() const { return bytesPerSector_; }
    uint32_t SectorsPerCluster() const { return sectorsPerCluster_; }
    uint64_t MftRecordCount() const { return mftRecordCount_; }

private:
    struct Run {
        uint64_t startCluster = 0;
        uint64_t clusterCount = 0;
    };

    struct DataStream {
        bool resident = false;
        uint64_t dataSize = 0;
        std::vector<uint8_t> residentData;
        std::vector<Run> runs;
    };

    bool ReadVolume(uint64_t offset, uint64_t size,
                    std::vector<uint8_t>& output,
                    std::string& error) const;
    bool ReadMftRecord(uint64_t record, std::vector<uint8_t>& output,
                       std::string& error) const;
    bool ParseDataStream(const std::vector<uint8_t>& record,
                         DataStream& stream,
                         std::string& error) const;
    bool ReadStream(const DataStream& stream,
                    std::vector<uint8_t>& output,
                    std::string& error) const;
    bool DecodeRunlist(const uint8_t* data, size_t length,
                       std::vector<Run>& runs,
                       std::string& error) const;
    bool ApplyFixups(std::vector<uint8_t>& record,
                     std::string& error) const;
    bool FindFile(const std::wstring& path, uint64_t& record,
                  std::string& error) const;

    ReadCallback reader_;
    uint32_t bytesPerSector_ = 512;
    uint32_t sectorsPerCluster_ = 8;
    uint32_t clusterSize_ = 4096;
    uint32_t recordSize_ = 1024;
    uint64_t totalSectors_ = 0;
    uint64_t mftCluster_ = 0;
    uint64_t mftRecordCount_ = 0;
    DataStream mftStream_;
};

}

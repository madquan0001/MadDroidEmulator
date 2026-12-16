#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include <string>
#include <vector>

namespace {

constexpr const char* kLogTag = "BtHciBridge";
constexpr uint8_t kHciCommandPkt = 0x01;
constexpr uint8_t kHciAclDataPkt = 0x02;
constexpr uint8_t kHciScoDataPkt = 0x03;
constexpr uint8_t kHciEventPkt = 0x04;
constexpr uint8_t kHciIsoDataPkt = 0x05;
constexpr uint8_t kHciVendorPkt = 0xFF;

struct alignas(8) EmbeddedBTConfig {
    uint8_t magic[8];
    uint8_t enabled;
    uint8_t bdaddr_le[6];
    uint8_t hci_version;
    uint16_t manufacturer_id;
    uint16_t hci_revision;
    uint16_t lmp_subversion;
    uint16_t reserved;
};

__attribute__((used))
volatile EmbeddedBTConfig gBtConfig = {
    {0xA5, 0x5A, 0x42, 0x54, 0x4E, 0x56, 0x02, 0x00},
    0,
    {0, 0, 0, 0, 0, 0},
    0x0C,
    0x001D,
    0x0214,
    0x0214,
    0
};

volatile sig_atomic_t gStopRequested = 0;

void handleSignal(int) {
    gStopRequested = 1;
}

bool writeAll(int fd, const uint8_t* data, size_t len) {
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n > 0) {
            written += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd {};
            pfd.fd = fd;
            pfd.events = POLLOUT;
            (void)poll(&pfd, 1, 200);
            continue;
        }
        return false;
    }
    return true;
}

int openUartTransport(const std::string& path) {
    int fd = open(path.c_str(), O_RDWR | O_NOCTTY);
    if (fd < 0) {
        return -1;
    }
    struct termios tty {};
    if (tcgetattr(fd, &tty) == 0) {
        cfmakeraw(&tty);
        (void)tcsetattr(fd, TCSANOW, &tty);
    }
    return fd;
}

size_t computeExpectedH4Length(const std::vector<uint8_t>& buf) {
    if (buf.empty()) {
        return 0;
    }
    switch (buf[0]) {
        case kHciCommandPkt:
            if (buf.size() < 4) return 0;
            return 4U + static_cast<size_t>(buf[3]);
        case kHciAclDataPkt:
            if (buf.size() < 5) return 0;
            return 5U + (static_cast<size_t>(buf[3]) | (static_cast<size_t>(buf[4]) << 8));
        case kHciScoDataPkt:
            if (buf.size() < 4) return 0;
            return 4U + static_cast<size_t>(buf[3]);
        case kHciEventPkt:
            if (buf.size() < 3) return 0;
            return 3U + static_cast<size_t>(buf[2]);
        case kHciIsoDataPkt:
            if (buf.size() < 5) return 0;
            return 5U + ((static_cast<size_t>(buf[3]) | (static_cast<size_t>(buf[4]) << 8)) & 0x3FFFU);
        default:
            return static_cast<size_t>(-1);
    }
}

bool maybeRewriteReadBDAddr(std::vector<uint8_t>& pkt) {
    if (gBtConfig.enabled == 0) {
        return false;
    }
    // HCI_EVENT_PKT (0x04), Command Complete (0x0E), param_len (0x0A),
    // num_cmds (any), opcode 0x1009 (0x09 0x10 = HCI_OP_READ_BD_ADDR), status 0x00, 6-byte LE BD_ADDR
    if (pkt.size() == 13 &&
        pkt[0] == kHciEventPkt &&
        pkt[1] == 0x0E &&
        pkt[2] == 0x0A &&
        pkt[4] == 0x09 &&
        pkt[5] == 0x10 &&
        pkt[6] == 0x00) {
        for (size_t i = 0; i < 6; ++i) {
            pkt[7 + i] = gBtConfig.bdaddr_le[i];
        }
        return true;
    }
    return false;
}

bool maybeRewriteLocalVersionInfo(std::vector<uint8_t>& pkt) {
    if (gBtConfig.enabled == 0 || gBtConfig.manufacturer_id == 0) {
        return false;
    }
    // HCI_EVENT_PKT (0x04), Command Complete (0x0E), param_len (0x0C = 12),
    // num_cmds (byte 3), opcode 0x1001 (0x01 0x10 = HCI_OP_READ_LOCAL_VERSION_INFORMATION),
    // status (byte 6 == 0x00), hci_ver (7), hci_rev (8..9), lmp_ver (10), mfg (11..12), lmp_subver (13..14)
    if (pkt.size() == 15 &&
        pkt[0] == kHciEventPkt &&
        pkt[1] == 0x0E &&
        pkt[2] == 0x0C &&
        pkt[4] == 0x01 &&
        pkt[5] == 0x10 &&
        pkt[6] == 0x00) {
        const uint8_t hciVer = gBtConfig.hci_version;
        const uint16_t mfg = gBtConfig.manufacturer_id;
        const uint16_t hciRev = gBtConfig.hci_revision;
        const uint16_t lmpSub = gBtConfig.lmp_subversion;
        pkt[7] = hciVer;
        pkt[8] = static_cast<uint8_t>(hciRev & 0xFFu);
        pkt[9] = static_cast<uint8_t>((hciRev >> 8) & 0xFFu);
        pkt[10] = hciVer;
        pkt[11] = static_cast<uint8_t>(mfg & 0xFFu);
        pkt[12] = static_cast<uint8_t>((mfg >> 8) & 0xFFu);
        pkt[13] = static_cast<uint8_t>(lmpSub & 0xFFu);
        pkt[14] = static_cast<uint8_t>((lmpSub >> 8) & 0xFFu);
        return true;
    }
    return false;
}

bool maybeRewriteLeMaxDataLength(std::vector<uint8_t>& pkt) {
    if (gBtConfig.enabled == 0) {
        return false;
    }
    // HCI_EVENT_PKT (0x04), Command Complete (0x0E), param_len (0x0C = 12),
    // num_cmds (byte 3), opcode 0x202F (0x2F 0x20 = HCI_LE_READ_MAXIMUM_DATA_LENGTH),
    // status (byte 6 == 0x00), max_tx_octets (7..8), max_tx_time (9..10), max_rx_octets (11..12), max_rx_time (13..14)
    if (pkt.size() == 15 &&
        pkt[0] == kHciEventPkt &&
        pkt[1] == 0x0E &&
        pkt[2] == 0x0C &&
        pkt[4] == 0x2F &&
        pkt[5] == 0x20 &&
        pkt[6] == 0x00) {
        // Standard BT 5.0-5.3 DLE limits: 251 octets / 2120 us TX & RX
        pkt[7] = 0xFB;
        pkt[8] = 0x00;
        pkt[9] = 0x48;
        pkt[10] = 0x08;
        pkt[11] = 0xFB;
        pkt[12] = 0x00;
        pkt[13] = 0x48;
        pkt[14] = 0x08;
        return true;
    }
    return false;
}

void sendCmdComplete(int vhciFd, uint16_t opcode, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> evt;
    evt.reserve(6 + payload.size());
    evt.push_back(kHciEventPkt);
    evt.push_back(0x0E);  // Command Complete
    evt.push_back(static_cast<uint8_t>(3 + payload.size()));
    evt.push_back(0x01);  // Num HCI Command Packets
    evt.push_back(static_cast<uint8_t>(opcode & 0xFFu));
    evt.push_back(static_cast<uint8_t>((opcode >> 8) & 0xFFu));
    evt.insert(evt.end(), payload.begin(), payload.end());
    (void)writeAll(vhciFd, evt.data(), evt.size());
}

void handleStandaloneHciCommand(int vhciFd, const uint8_t* cmd, size_t len) {
    if (len < 4 || cmd[0] != kHciCommandPkt) {
        return;
    }
    const uint16_t opcode = static_cast<uint16_t>(cmd[1]) | (static_cast<uint16_t>(cmd[2]) << 8);
    const uint8_t ogf = static_cast<uint8_t>(opcode >> 10);

    // Handle standard Core / Informational / LE commands required by Android Fluoride BT 5.3 init
    switch (opcode) {
        case 0x0C03:  // HCI_Reset
            sendCmdComplete(vhciFd, opcode, {0x00});
            return;

        case 0x1001: {  // HCI_Read_Local_Version_Information
            const uint8_t hciVer = gBtConfig.enabled ? gBtConfig.hci_version : 0x0C;
            const uint16_t mfg = (gBtConfig.enabled && gBtConfig.manufacturer_id != 0) ? gBtConfig.manufacturer_id : 0x000Fu;
            const uint16_t rev = gBtConfig.enabled ? gBtConfig.hci_revision : 0x0100u;
            const uint16_t sub = gBtConfig.enabled ? gBtConfig.lmp_subversion : 0x6119u;
            sendCmdComplete(vhciFd, opcode, {
                0x00,
                hciVer,
                static_cast<uint8_t>(rev & 0xFFu), static_cast<uint8_t>((rev >> 8) & 0xFFu),
                hciVer,
                static_cast<uint8_t>(mfg & 0xFFu), static_cast<uint8_t>((mfg >> 8) & 0xFFu),
                static_cast<uint8_t>(sub & 0xFFu), static_cast<uint8_t>((sub >> 8) & 0xFFu)
            });
            return;
        }

        case 0x1002: {  // HCI_Read_Local_Supported_Commands (64-byte BT 5.3 controller command mask)
            std::vector<uint8_t> p(65, 0x00);
            p[0] = 0x00;  // status
            p[1 + 0]  = 0xFF;  // Inquiry / Cancel / Periodic / Create Conn / Disconnect / Create Conn Cancel
            p[1 + 1]  = 0xEF;  // Accept/Reject Conn, Link Key Req Reply, PIN Code, Change Packet Type, Auth
            p[1 + 2]  = 0xFF;  // Set Conn Encryption, Remote Name Req, Read Remote Features/Version/Clock
            p[1 + 5]  = 0xFE;  // Set Event Mask, Reset, Set Event Filter, Flush
            p[1 + 6]  = 0xDB;  // Write Local Name, Read Local Name, Conn Accept/Page Timeout
            p[1 + 7]  = 0xFD;  // Scan Enable, Page/Inquiry Scan Activity, Auth Enable, Class of Device
            p[1 + 8]  = 0x7B;  // Voice Setting, Flush Timeout, Num Broadcast Retrans, Hold Mode
            p[1 + 9]  = 0x87;  // Transmit Power, SCO Flow Control, Host Buffer Size
            p[1 + 10] = 0x5B;  // Read/Write Link Supervision Timeout, Supported IAC, Inquiry Scan Type
            p[1 + 14] = 0xE8;  // Read Local Version / Commands / Features / Ext Features / Buffer Size / BD_ADDR
            p[1 + 15] = 0x3D;  // Read Failed Contact / Link Quality / RSSI / AFH Channel Map / Clock
            p[1 + 17] = 0xF7;  // Write Simple Pairing Mode, Read Inquiry Resp Tx Power, EIR
            p[1 + 18] = 0x73;  // Send Keypress, IO Cap Req, User Confirm/Passkey
            p[1 + 22] = 0x04;  // Set Event Mask Page 2
            p[1 + 24] = 0x60;  // Read/Write LE Host Support
            p[1 + 25] = 0xF7;  // LE Set Event Mask, LE Read Buffer Size, LE Read Local Features, Random Addr
            p[1 + 26] = 0xFF;  // LE Adv / Scan / Create Conn / Filter Accept List
            p[1 + 27] = 0xFF;  // LE Conn Update / Channel Class / Encrypt / Rand / LTK
            p[1 + 28] = 0x7F;  // LE Supported States / Receiver & Transmitter Test
            p[1 + 32] = 0x30;  // Read/Write Secure Connections Host Support
            p[1 + 33] = 0xF0;  // LE Set Data Length, Read/Write Suggested Default Data Length
            p[1 + 34] = 0xFE;  // LE Resolving List, RPA Timeout, Addr Resolution Enable
            p[1 + 35] = 0x7F;  // LE Read Maximum Data Length, LE PHY
            p[1 + 36] = 0xFF;  // LE Extended Advertising / Scan
            p[1 + 37] = 0xFF;  // LE Extended Create Conn / Periodic Adv
            p[1 + 38] = 0xFF;  // LE Periodic Adv List / Transmit Power / RF Path Comp
            p[1 + 39] = 0x3F;  // LE Privacy Mode / Periodic Adv List Size
            p[1 + 41] = 0x40;  // LE Read Buffer Size v2
            sendCmdComplete(vhciFd, opcode, p);
            return;
        }

        case 0x1003:  // HCI_Read_Local_Supported_Features (8 bytes)
            sendCmdComplete(vhciFd, opcode, {0x00, 0xFF, 0xFE, 0x8F, 0xFE, 0xDB, 0xFF, 0x7B, 0x87});
            return;

        case 0x1004: {  // HCI_Read_Local_Extended_Features
            const uint8_t page = (len >= 5) ? cmd[4] : 0;
            if (page == 0) {
                sendCmdComplete(vhciFd, opcode, {0x00, 0x00, 0x02, 0xFF, 0xFE, 0x8F, 0xFE, 0xDB, 0xFF, 0x7B, 0x87});
            } else if (page == 1) {
                // SSP Host (bit 0) + LE Supported Host (bit 1) + Simultaneous LE/BR (bit 2) + Secure Connections Host (bit 3)
                sendCmdComplete(vhciFd, opcode, {0x00, 0x01, 0x02, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
            } else if (page == 2) {
                sendCmdComplete(vhciFd, opcode, {0x00, 0x02, 0x02, 0x5F, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
            } else {
                sendCmdComplete(vhciFd, opcode, {0x12, page, 0x02, 0, 0, 0, 0, 0, 0, 0, 0});
            }
            return;
        }

        case 0x1005:  // HCI_Read_Buffer_Size: ACL=1021, SCO=255, ACL_cnt=8, SCO_cnt=4
            sendCmdComplete(vhciFd, opcode, {0x00, 0xFD, 0x03, 0xFF, 0x08, 0x00, 0x04, 0x00});
            return;

        case 0x1009: {  // HCI_Read_BD_ADDR
            if (gBtConfig.enabled) {
                sendCmdComplete(vhciFd, opcode, {
                    0x00,
                    gBtConfig.bdaddr_le[0], gBtConfig.bdaddr_le[1], gBtConfig.bdaddr_le[2],
                    gBtConfig.bdaddr_le[3], gBtConfig.bdaddr_le[4], gBtConfig.bdaddr_le[5]
                });
            } else {
                sendCmdComplete(vhciFd, opcode, {0x00, 0x48, 0x55, 0x90, 0xB4, 0x5A, 0x3C});
            }
            return;
        }

        case 0x0C14: {  // HCI_Read_Local_Name (248 bytes)
            std::vector<uint8_t> p(249, 0x00);
            sendCmdComplete(vhciFd, opcode, p);
            return;
        }

        case 0x0C15:  // HCI_Read_Connection_Accept_Timeout
            sendCmdComplete(vhciFd, opcode, {0x00, 0xA0, 0x1F});
            return;

        case 0x0C17:  // HCI_Read_Page_Timeout
            sendCmdComplete(vhciFd, opcode, {0x00, 0x00, 0x20});
            return;

        case 0x0C19:  // HCI_Read_Scan_Enable
            sendCmdComplete(vhciFd, opcode, {0x00, 0x00});
            return;

        case 0x0C1B:  // HCI_Read_Page_Scan_Activity
            sendCmdComplete(vhciFd, opcode, {0x00, 0x00, 0x08, 0x12, 0x00});
            return;

        case 0x0C1D:  // HCI_Read_Inquiry_Scan_Activity
            sendCmdComplete(vhciFd, opcode, {0x00, 0x00, 0x10, 0x12, 0x00});
            return;

        case 0x0C1F:  // HCI_Read_Authentication_Enable
            sendCmdComplete(vhciFd, opcode, {0x00, 0x00});
            return;

        case 0x0C23:  // HCI_Read_Class_of_Device (Smartphone 0x5A020C)
            sendCmdComplete(vhciFd, opcode, {0x00, 0x0C, 0x02, 0x5A});
            return;

        case 0x0C25:  // HCI_Read_Voice_Setting
            sendCmdComplete(vhciFd, opcode, {0x00, 0x60, 0x00});
            return;

        case 0x0C38:  // HCI_Read_Number_Of_Supported_IAC
            sendCmdComplete(vhciFd, opcode, {0x00, 0x01});
            return;

        case 0x0C39:  // HCI_Read_Current_IAC_LAP (GIAC 0x9E8B33)
            sendCmdComplete(vhciFd, opcode, {0x00, 0x01, 0x33, 0x8B, 0x9E});
            return;

        case 0x0C42:  // HCI_Read_Inquiry_Scan_Type
            sendCmdComplete(vhciFd, opcode, {0x00, 0x01});
            return;

        case 0x0C44:  // HCI_Read_Inquiry_Mode
            sendCmdComplete(vhciFd, opcode, {0x00, 0x02});
            return;

        case 0x0C46:  // HCI_Read_Page_Scan_Type
            sendCmdComplete(vhciFd, opcode, {0x00, 0x01});
            return;

        case 0x0C51: {  // HCI_Read_Extended_Inquiry_Response (1 + 240 bytes)
            std::vector<uint8_t> p(242, 0x00);
            sendCmdComplete(vhciFd, opcode, p);
            return;
        }

        case 0x0C55:  // HCI_Read_Simple_Pairing_Mode (0x0C55)
        case 0x0C56:  // HCI_Write_Simple_Pairing_Mode
            sendCmdComplete(vhciFd, opcode, opcode == 0x0C55 ? std::vector<uint8_t>{0x00, 0x01} : std::vector<uint8_t>{0x00});
            return;

        case 0x0C58:  // HCI_Read_Inquiry_Response_Transmit_Power_Level
            sendCmdComplete(vhciFd, opcode, {0x00, 0x04});
            return;

        case 0x0C5A:  // HCI_Read_Default_Erroneous_Data_Reporting
            sendCmdComplete(vhciFd, opcode, {0x00, 0x00});
            return;

        case 0x0C6C:  // HCI_Read_LE_Host_Support
            sendCmdComplete(vhciFd, opcode, {0x00, 0x01, 0x00});
            return;

        case 0x0C79:  // HCI_Read_Secure_Connections_Host_Support
            sendCmdComplete(vhciFd, opcode, {0x00, 0x01});
            return;

        case 0x0C0D:  // HCI_Read_Stored_Link_Key
            sendCmdComplete(vhciFd, opcode, {0x00, 0x00, 0x00, 0x00, 0x00});
            return;

        case 0x0C12:  // HCI_Delete_Stored_Link_Key
            sendCmdComplete(vhciFd, opcode, {0x00, 0x00, 0x00});
            return;

        case 0x1007:  // HCI_Read_Country_Code
            sendCmdComplete(vhciFd, opcode, {0x00, 0x00});
            return;

        case 0x100B:  // HCI_Read_Local_Supported_Codecs
            sendCmdComplete(vhciFd, opcode, {0x00, 0x02, 0x02, 0x05, 0x00});
            return;

        case 0x2018: {  // HCI_LE_Rand (8 random bytes)
            sendCmdComplete(vhciFd, opcode, {0x00, 0x5A, 0x31, 0x7E, 0x92, 0xC4, 0x19, 0x8B, 0x4D});
            return;
        }

        case 0x202D:  // HCI_LE_Set_Address_Resolution_Enable
            sendCmdComplete(vhciFd, opcode, {0x00});
            return;

        case 0x2002:  // HCI_LE_Read_Buffer_Size: 251 bytes x 8 pkts
            sendCmdComplete(vhciFd, opcode, {0x00, 0xFB, 0x00, 0x08});
            return;

        case 0x2003:  // HCI_LE_Read_Local_Supported_Features (8 bytes: Encryption, DLE, 2M PHY, Ext Adv, Periodic Adv, CSA#2)
            sendCmdComplete(vhciFd, opcode, {0x00, 0xFF, 0x7F, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00});
            return;

        case 0x2007:  // HCI_LE_Read_Advertising_Physical_Channel_Tx_Power
            sendCmdComplete(vhciFd, opcode, {0x00, 0x04});
            return;

        case 0x200F:  // HCI_LE_Read_Filter_Accept_List_Size
            sendCmdComplete(vhciFd, opcode, {0x00, 0x10});
            return;

        case 0x201C:  // HCI_LE_Read_Supported_States (8 bytes)
            sendCmdComplete(vhciFd, opcode, {0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x03, 0x00, 0x00});
            return;

        case 0x2023:  // HCI_LE_Read_Suggested_Default_Data_Length (251 octets, 2120 us)
            sendCmdComplete(vhciFd, opcode, {0x00, 0xFB, 0x00, 0x48, 0x08});
            return;

        case 0x202A:  // HCI_LE_Read_Resolving_List_Size
            sendCmdComplete(vhciFd, opcode, {0x00, 0x10});
            return;

        case 0x202F:  // HCI_LE_Read_Maximum_Data_Length (BT 5.3: 251 octets / 2120 us TX & RX)
            sendCmdComplete(vhciFd, opcode, {0x00, 0xFB, 0x00, 0x48, 0x08, 0xFB, 0x00, 0x48, 0x08});
            return;

        case 0x203A:  // HCI_LE_Read_Maximum_Advertising_Data_Length (1650 bytes)
            sendCmdComplete(vhciFd, opcode, {0x00, 0x72, 0x06});
            return;

        case 0x203B:  // HCI_LE_Read_Number_Of_Supported_Advertising_Sets (8)
            sendCmdComplete(vhciFd, opcode, {0x00, 0x08});
            return;

        case 0x204A:  // HCI_LE_Read_Periodic_Advertiser_List_Size (8 entries)
            sendCmdComplete(vhciFd, opcode, {0x00, 0x08});
            return;

        case 0x204B:  // HCI_LE_Read_Transmit_Power (-20..+10 dBm)
            sendCmdComplete(vhciFd, opcode, {0x00, 0xEC, 0x0A});
            return;

        case 0x204C:  // HCI_LE_Read_RF_Path_Compensation (0, 0)
            sendCmdComplete(vhciFd, opcode, {0x00, 0x00, 0x00, 0x00, 0x00});
            return;

        case 0x2060:  // HCI_LE_Read_Buffer_Size_V2 (ACL 251x8, ISO 251x4)
            sendCmdComplete(vhciFd, opcode, {0x00, 0xFB, 0x00, 0x08, 0xFB, 0x00, 0x04});
            return;

        case 0xFD53:  // Android/Broadcom LE_Get_Vendor_Capabilities (v1.04)
            sendCmdComplete(vhciFd, opcode, {
                0x00,        // status: Success
                0x08,        // max_advt_instances = 8
                0x01,        // offloaded_resolution_of_private_address = supported
                0x00, 0x04,  // total_scan_results_storage = 1024 bytes
                0x10,        // max_irk_list_sz = 16
                0x00,        // filtering_support = 0 (aligned with GattService mMaxScanFilters=0)
                0x00,        // max_filter = 0
                0x00,        // activity_energy_info_support = 0
                0x04, 0x01,  // version_supported = 1.04
                0x10, 0x00,  // total_num_of_advt_tracked = 16
                0x01,        // extended_scan_support = 1
                0x00,        // debug_logging_supported = 0
                0x01,        // le_address_generation_offloading_support = 1
                0x00, 0x00, 0x00, 0x00,  // a2dp_source_offload_capability_mask (aligned with A2dpOffloadEnabled=false)
                0x00,        // bluetooth_quality_report_support = 0
                0x00, 0x00, 0x00, 0x00   // dynamic_audio_buffer_support = 0
            });
            return;

        case 0xFD57: {  // Android LE_Adv_Filter (APCF)
            const uint8_t subOp = (len >= 5) ? cmd[4] : 0x00;
            const uint8_t arg1 = (len >= 6) ? cmd[5] : 0x00;
            if (subOp == 0x00) {
                // APCF_ENABLE: status, apcf_opcode(0x00), apcf_enable(arg1)
                sendCmdComplete(vhciFd, opcode, {0x00, 0x00, arg1});
            } else if (subOp == 0xFF) {
                // APCF_READ_EXTENDED_FEATURES: status, apcf_opcode(0xFF), features_mask(u16 LE)
                sendCmdComplete(vhciFd, opcode, {0x00, 0xFF, 0x03, 0x00});
            } else {
                // APCF filter add/delete/clear: status, apcf_opcode, apcf_action(arg1), available_spaces(16)
                sendCmdComplete(vhciFd, opcode, {0x00, subOp, arg1, 0x10});
            }
            return;
        }

        case 0xFD54:  // LE_Multi_Advt
        case 0xFD56:  // LE_Batch_Scan
        case 0xFD58:  // LE_Track_Adv
        case 0xFD5A: {  // LE_Extended_Scan_Params
            const uint8_t subOp = (len >= 5) ? cmd[4] : static_cast<uint8_t>(0x00);
            sendCmdComplete(vhciFd, opcode, {0x00, subOp});
            return;
        }

        default:
            if (ogf == 0x3F) {
                // Vendor-specific command: cleanly report Unknown HCI Command (0x01)
                sendCmdComplete(vhciFd, opcode, {0x01});
            } else {
                // Standard Set/Write/Enable commands succeed cleanly
                sendCmdComplete(vhciFd, opcode, {0x00});
            }
            return;
    }
}

void runStandaloneBt53Controller(int vhciFd) {
    __android_log_print(ANDROID_LOG_INFO, kLogTag, "Standalone BT 5.3 VHCI controller active");
    uint8_t ioTmp[2058];
    uint32_t cmdCount = 0;
    while (!gStopRequested) {
        struct pollfd pfd {};
        pfd.fd = vhciFd;
        pfd.events = POLLIN;
        int ready = poll(&pfd, 1, 500);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ready == 0) {
            continue;
        }
        if ((pfd.revents & (POLLIN | POLLERR)) != 0) {
            ssize_t n = read(vhciFd, ioTmp, sizeof(ioTmp));
            if (n > 0) {
                if (ioTmp[0] == kHciCommandPkt) {
                    if (cmdCount < 16 && n >= 4) {
                        const uint16_t op = static_cast<uint16_t>(ioTmp[1]) | (static_cast<uint16_t>(ioTmp[2]) << 8);
                        __android_log_print(ANDROID_LOG_INFO, kLogTag, "standalone hci cmd#%u op=0x%04x len=%zd", cmdCount, op, n);
                    }
                    ++cmdCount;
                    handleStandaloneHciCommand(vhciFd, ioTmp, static_cast<size_t>(n));
                }
            } else if (n < 0 && errno != EINTR && errno != EAGAIN) {
                break;
            }
        }
    }
}

}  // namespace

int main(int argc, char** argv) {
    signal(SIGINT, handleSignal);
    signal(SIGTERM, handleSignal);
    signal(SIGPIPE, SIG_IGN);

    std::string uartPath = "/dev/ttyHS0";
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        const std::string pfx1 = "-virtio_console_dev=";
        const std::string pfx2 = "--virtio_console_dev=";
        const std::string pfx3 = "--uart=";
        if (arg.rfind(pfx1, 0) == 0) {
            uartPath = arg.substr(pfx1.size());
        } else if (arg.rfind(pfx2, 0) == 0) {
            uartPath = arg.substr(pfx2.size());
        } else if (arg.rfind(pfx3, 0) == 0) {
            uartPath = arg.substr(pfx3.size());
        } else if ((arg == "-virtio_console_dev" || arg == "--virtio_console_dev" || arg == "-p" || arg == "--uart") && i + 1 < argc) {
            uartPath = argv[++i];
        }
    }

    const bool isStandalonePlatform = (access("/dev/kgsl-3d0", F_OK) != 0);

    int vhciFd = open("/dev/vhci", O_RDWR);
    if (vhciFd < 0) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "open hci transport failed: %s", strerror(errno));
        return 1;
    }

    if (isStandalonePlatform) {
        // Immediately enter standalone BT 5.3 responder without waiting for non-existent UART
        // so Linux kernel hci_init0_sync completes well within its 2000ms HCI_CMD_TIMEOUT.
        runStandaloneBt53Controller(vhciFd);
        close(vhciFd);
        return 0;
    }

    int uartFd = -1;
    for (int attempt = 0; attempt < 15 && uartFd < 0 && !gStopRequested; ++attempt) {
        uartFd = openUartTransport(uartPath);
        if (uartFd < 0 && uartPath != "/dev/bluetooth0") {
            uartFd = openUartTransport("/dev/bluetooth0");
        }
        if (uartFd < 0) {
            usleep(100000);
        }
    }
    if (uartFd < 0) {
        runStandaloneBt53Controller(vhciFd);
        close(vhciFd);
        return 0;
    }

    __android_log_print(ANDROID_LOG_INFO, kLogTag, "HCI transport bridge ready (%s)", uartPath.c_str());

    std::vector<uint8_t> rxBuf;
    rxBuf.reserve(2048);
    uint8_t ioTmp[2058];
    bool discardInitialUart = true;
    uint32_t txCount = 0;
    uint32_t rxCount = 0;

    while (!gStopRequested) {
        struct pollfd fds[2] {};
        fds[0].fd = vhciFd;
        fds[0].events = POLLIN;
        fds[1].fd = uartFd;
        fds[1].events = POLLIN;

        int ready = poll(fds, 2, -1);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ready == 0) {
            continue;
        }

        if ((fds[0].revents & (POLLIN | POLLERR)) != 0) {
            ssize_t n = read(vhciFd, ioTmp, sizeof(ioTmp));
            if (n > 0) {
                if (ioTmp[0] != kHciVendorPkt) {
                    if (!writeAll(uartFd, ioTmp, static_cast<size_t>(n))) {
                        __android_log_print(ANDROID_LOG_WARN, kLogTag, "uart write err=%d", errno);
                        usleep(50000);
                    } else {
                        discardInitialUart = false;
                        if (txCount < 3) {
                            __android_log_print(
                                ANDROID_LOG_INFO,
                                kLogTag,
                                "tx hci pkt#%u type=0x%02x len=%zd",
                                txCount,
                                ioTmp[0],
                                n
                            );
                        }
                        ++txCount;
                    }
                }
            } else if (n < 0 && errno != EINTR && errno != EAGAIN) {
                break;
            }
        }

        if ((fds[1].revents & POLLHUP) != 0) {
            usleep(50000);
            continue;
        }

        if ((fds[1].revents & (POLLIN | POLLERR)) != 0) {
            ssize_t n = read(uartFd, ioTmp, sizeof(ioTmp));
            if (n > 0) {
                if (discardInitialUart) {
                    continue;
                }
                rxBuf.insert(rxBuf.end(), ioTmp, ioTmp + n);
                while (!rxBuf.empty()) {
                    size_t expected = computeExpectedH4Length(rxBuf);
                    if (expected == static_cast<size_t>(-1)) {
                        rxBuf.erase(rxBuf.begin());
                        continue;
                    }
                    if (expected == 0 || rxBuf.size() < expected) {
                        break;
                    }
                    std::vector<uint8_t> pkt(rxBuf.begin(), rxBuf.begin() + static_cast<ptrdiff_t>(expected));
                    rxBuf.erase(rxBuf.begin(), rxBuf.begin() + static_cast<ptrdiff_t>(expected));
                    const bool rewroteMac = maybeRewriteReadBDAddr(pkt);
                    if (rewroteMac) {
                        __android_log_print(ANDROID_LOG_INFO, kLogTag, "applied controller NV BD_ADDR");
                    }
                    const bool rewroteVer = maybeRewriteLocalVersionInfo(pkt);
                    if (rewroteVer) {
                        __android_log_print(ANDROID_LOG_INFO, kLogTag, "applied controller NV version info");
                    }
                    (void)maybeRewriteLeMaxDataLength(pkt);
                    if (rxCount < 3) {
                        __android_log_print(
                            ANDROID_LOG_INFO,
                            kLogTag,
                            "rx hci pkt#%u type=0x%02x len=%zu",
                            rxCount,
                            pkt[0],
                            pkt.size()
                        );
                    }
                    ++rxCount;
                    if (!writeAll(vhciFd, pkt.data(), pkt.size())) {
                        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "hci write err=%d", errno);
                        gStopRequested = 1;
                        break;
                    }
                }
            } else if (n == 0) {
                usleep(20000);
            } else if (errno != EINTR && errno != EAGAIN) {
                usleep(50000);
            }
        }
    }

    close(uartFd);
    close(vhciFd);
    return 0;
}

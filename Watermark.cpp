#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <cstdlib>
#include <cstring>

using namespace std;
typedef unsigned char byte;

#pragma pack(push, 1)
struct BMPHeader {
    unsigned short bfType;
    unsigned int bfSize;
    unsigned short bfReserved1;
    unsigned short bfReserved2;
    unsigned int bfOffBits;
};
struct DIBHeader {
    unsigned int biSize;
    int biWidth;
    int biHeight;
    unsigned short biPlanes;
    unsigned short biBitCount;
    unsigned int biCompression;
    unsigned int biSizeImage;
    int biXPelsPerMeter;
    int biYPelsPerMeter;
    unsigned int biClrUsed;
    unsigned int biClrImportant;
};
#pragma pack(pop)

// --- AES-128 S-BOX ---
static const byte sbox[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const byte inv_sbox[256] = {
0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static const byte rcon[11] = {
0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36
};

byte gfMul(byte a, byte b) {
    byte p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        byte hi = a & 0x80;
        a <<= 1;
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

byte xtime(byte x) {
    return (byte)((x << 1) ^ (((x >> 7) & 1) * 0x1b));
}

void keyExpansion(const byte key[16], byte roundKey[176]) {
    memcpy(roundKey, key, 16);
    int bytesGenerated = 16;
    int rconIter = 1;
    byte temp[4];
    while (bytesGenerated < 176) {
        for (int i = 0; i < 4; i++) temp[i] = roundKey[bytesGenerated - 4 + i];
        if (bytesGenerated % 16 == 0) {
            byte t = temp[0];
            temp[0] = sbox[temp[1]] ^ rcon[rconIter++];
            temp[1] = sbox[temp[2]];
            temp[2] = sbox[temp[3]];
            temp[3] = sbox[t];
        }
        for (int i = 0; i < 4; i++) {
            roundKey[bytesGenerated] = roundKey[bytesGenerated - 16] ^ temp[i];
            bytesGenerated++;
        }
    }
}

void addRoundKey(byte state[16], const byte roundKey[176], int round) {
    for (int i = 0; i < 16; i++) state[i] ^= roundKey[round * 16 + i];
}

void subBytes(byte state[16], const byte box[256]) {
    for (int i = 0; i < 16; i++) state[i] = box[state[i]];
}

void shiftRows(byte state[16]) {
    byte temp[16];
    temp[0] = state[0]; temp[4] = state[4]; temp[8] = state[8]; temp[12] = state[12];
    temp[1] = state[5]; temp[5] = state[9]; temp[9] = state[13]; temp[13] = state[1];
    temp[2] = state[10]; temp[6] = state[14]; temp[10] = state[2]; temp[14] = state[6];
    temp[3] = state[15]; temp[7] = state[3]; temp[11] = state[7]; temp[15] = state[11];
    memcpy(state, temp, 16);
}

void invShiftRows(byte state[16]) {
    byte temp[16];
    temp[0] = state[0]; temp[4] = state[4]; temp[8] = state[8]; temp[12] = state[12];
    temp[1] = state[13]; temp[5] = state[1]; temp[9] = state[5]; temp[13] = state[9];
    temp[2] = state[10]; temp[6] = state[14]; temp[10] = state[2]; temp[14] = state[6];
    temp[3] = state[7]; temp[7] = state[11]; temp[11] = state[15]; temp[15] = state[3];
    memcpy(state, temp, 16);
}

void mixColumns(byte state[16]) {
    for (int i = 0; i < 4; i++) {
        byte a0 = state[i*4], a1 = state[i*4+1], a2 = state[i*4+2], a3 = state[i*4+3];
        state[i*4]   = gfMul(a0,2) ^ gfMul(a1,3) ^ a2 ^ a3;
        state[i*4+1] = a0 ^ gfMul(a1,2) ^ gfMul(a2,3) ^ a3;
        state[i*4+2] = a0 ^ a1 ^ gfMul(a2,2) ^ gfMul(a3,3);
        state[i*4+3] = gfMul(a0,3) ^ a1 ^ a2 ^ gfMul(a3,2);
    }
}

void invMixColumns(byte state[16]) {
    for (int i = 0; i < 4; i++) {
        byte a0 = state[i*4], a1 = state[i*4+1], a2 = state[i*4+2], a3 = state[i*4+3];
        state[i*4]   = gfMul(a0,14) ^ gfMul(a1,11) ^ gfMul(a2,13) ^ gfMul(a3,9);
        state[i*4+1] = gfMul(a0,9)  ^ gfMul(a1,14) ^ gfMul(a2,11) ^ gfMul(a3,13);
        state[i*4+2] = gfMul(a0,13) ^ gfMul(a1,9)  ^ gfMul(a2,14) ^ gfMul(a3,11);
        state[i*4+3] = gfMul(a0,11) ^ gfMul(a1,13) ^ gfMul(a2,9)  ^ gfMul(a3,14);
    }
}

void aesEncryptBlock(const byte in[16], byte out[16], const byte roundKey[176]) {
    byte state[16];
    memcpy(state, in, 16);
    addRoundKey(state, roundKey, 0);
    for (int r = 1; r <= 10; r++) {
        subBytes(state, sbox);
        shiftRows(state);
        if (r < 10) mixColumns(state);
        addRoundKey(state, roundKey, r);
    }
    memcpy(out, state, 16);
}

void aesDecryptBlock(const byte in[16], byte out[16], const byte roundKey[176]) {
    byte state[16];
    memcpy(state, in, 16);
    addRoundKey(state, roundKey, 10);
    for (int r = 9; r >= 0; r--) {
        invShiftRows(state);
        subBytes(state, inv_sbox);
        addRoundKey(state, roundKey, r);
        if (r > 0) invMixColumns(state);
    }
    memcpy(out, state, 16);
}

unsigned int crc32(const string& data) {
    unsigned int crc = 0xFFFFFFFF;
    for (size_t i = 0; i < data.size(); i++) {
        crc ^= (unsigned char)data[i];
        for (int b = 0; b < 8; b++) {
            if (crc & 1) crc = (crc >> 1) ^ 0xEDB88320;
            else crc >>= 1;
        }
    }
    return ~crc;
}

string uintToBytes(unsigned int v) {
    string s(4, '\0');
    s[0] = (char)(v & 0xFF);
    s[1] = (char)((v >> 8) & 0xFF);
    s[2] = (char)((v >> 16) & 0xFF);
    s[3] = (char)((v >> 24) & 0xFF);
    return s;
}

unsigned int bytesToUint(const string& s) {
    return ((unsigned int)(unsigned char)s[0]) |
           ((unsigned int)(unsigned char)s[1] << 8) |
           ((unsigned int)(unsigned char)s[2] << 16) |
           ((unsigned int)(unsigned char)s[3] << 24);
}

const unsigned char FONT5X7[][5] = {
    {0x00,0x00,0x00,0x00,0x00},{0x7E,0x11,0x11,0x11,0x7E},{0x7F,0x49,0x49,0x49,0x36},
    {0x3E,0x41,0x41,0x41,0x22},{0x7F,0x41,0x41,0x22,0x1C},{0x7F,0x49,0x49,0x49,0x41},
    {0x7F,0x09,0x09,0x09,0x01},{0x3E,0x41,0x49,0x49,0x7A},{0x7F,0x08,0x08,0x08,0x7F},
    {0x00,0x41,0x7F,0x41,0x00},{0x20,0x40,0x41,0x3F,0x01},{0x7F,0x08,0x14,0x22,0x41},
    {0x7F,0x40,0x40,0x40,0x40},{0x7F,0x02,0x0C,0x02,0x7F},{0x7F,0x04,0x08,0x10,0x7F},
    {0x3E,0x41,0x41,0x41,0x3E},{0x7F,0x09,0x09,0x09,0x06},{0x3E,0x41,0x51,0x21,0x5E},
    {0x7F,0x09,0x19,0x29,0x46},{0x46,0x49,0x49,0x49,0x31},{0x01,0x01,0x7F,0x01,0x01},
    {0x3F,0x40,0x40,0x40,0x3F},{0x1F,0x20,0x40,0x20,0x1F},{0x3F,0x40,0x38,0x40,0x3F},
    {0x63,0x14,0x08,0x14,0x63},{0x07,0x08,0x70,0x08,0x07},{0x61,0x51,0x49,0x45,0x43},
    {0x3E,0x51,0x49,0x45,0x3E},{0x00,0x42,0x7F,0x40,0x00},{0x42,0x61,0x51,0x49,0x46},
    {0x21,0x41,0x45,0x4B,0x31},{0x18,0x14,0x12,0x7F,0x10},{0x27,0x45,0x45,0x45,0x39},
    {0x3C,0x4A,0x49,0x49,0x30},{0x01,0x71,0x09,0x05,0x03},{0x36,0x49,0x49,0x49,0x36},
    {0x06,0x49,0x49,0x29,0x1E},{0x00,0x36,0x36,0x00,0x00},{0x08,0x08,0x08,0x08,0x08}
};

int charToFontIndex(char c) {
    if (c >= 'A' && c <= 'Z') return 1 + (c - 'A');
    if (c >= '0' && c <= '9') return 27 + (c - '0');
    if (c == ':') return 37;
    if (c == '-') return 38;
    return 0;
}

void addVisibleWatermark(const string& inputFile, const string& outputFile, const string& text) {
    ifstream in(inputFile.c_str(), ios::binary);
    if (!in) { cout << "[!] Cannot open input file.\n"; return; }
    BMPHeader bmp; DIBHeader dib;
    in.read((char*)&bmp, sizeof(bmp));
    in.read((char*)&dib, sizeof(dib));
    if (dib.biBitCount != 24) { cout << "[!] Need 24-bit BMP.\n"; return; }
    int width = dib.biWidth, height = abs(dib.biHeight);
    int rowSize = (width * 3 + 3) & (~3);
    vector<byte> pixelData(rowSize * height);
    in.read((char*)pixelData.data(), pixelData.size());
    in.close();

    int bannerH = 60;
    if (bannerH > height) bannerH = height;

    for (int y = 0; y < bannerH; y++)
        for (int x = 0; x < width; x++) {
            int idx = y * rowSize + x * 3;
            pixelData[idx] = 40; pixelData[idx+1] = 20; pixelData[idx+2] = 20;
        }

    int scale = 3;
    int charW = 5 * scale + scale;
    int startX = 10;
    int startY = (bannerH - 7 * scale) / 2;
    if (startY < 2) startY = 2;

    for (size_t i = 0; i < text.size(); i++) {
        int fi = charToFontIndex(text[i]);
        for (int col = 0; col < 5; col++) {
            unsigned char bits = FONT5X7[fi][col];
            for (int row = 0; row < 7; row++)
                if (bits & (1 << row))
                    for (int sx = 0; sx < scale; sx++)
                        for (int sy = 0; sy < scale; sy++) {
                            int px = startX + (int)i * charW + col * scale + sx;
                            int py = startY + (6 - row) * scale + sy;
                            if (px >= 0 && px < width && py >= 0 && py < bannerH) {
                                int idx = py * rowSize + px * 3;
                                pixelData[idx] = 255; pixelData[idx+1] = 255; pixelData[idx+2] = 255;
                            }
                        }
        }
    }

    ofstream out(outputFile.c_str(), ios::binary);
    out.write((char*)&bmp, sizeof(bmp));
    out.write((char*)&dib, sizeof(dib));
    out.write((char*)pixelData.data(), pixelData.size());
    out.close();
    cout << "[+] Visible watermark saved to: " << outputFile << endl;
}

void hideInvisibleWatermark(const string& inputFile, const string& outputFile, const string& secret, const string& keyStr) {
    ifstream in(inputFile.c_str(), ios::binary);
    if (!in) { cout << "[!] Cannot open file.\n"; return; }
    BMPHeader bmp; DIBHeader dib;
    in.read((char*)&bmp, sizeof(bmp));
    in.read((char*)&dib, sizeof(dib));
    if (dib.biBitCount != 24) { cout << "[!] Need 24-bit BMP.\n"; return; }
    int rowSize = (dib.biWidth * 3 + 3) & (~3);
    int height = abs(dib.biHeight);
    vector<byte> pixelData(rowSize * height);
    in.read((char*)pixelData.data(), pixelData.size());
    in.close();

    byte key[16];
    memset(key, 0, 16);
    for (size_t i = 0; i < keyStr.size() && i < 16; i++) key[i] = (byte)keyStr[i];
    byte roundKey[176];
    keyExpansion(key, roundKey);

    unsigned int hash = crc32(secret);
    string payload = uintToBytes(hash) + secret;

    size_t padLen = 16 - (payload.size() % 16);
    payload.append(padLen, (char)padLen);

    string cipher;
    cipher.resize(payload.size());
    for (size_t i = 0; i < payload.size(); i += 16) {
        byte inBlock[16], outBlock[16];
        memcpy(inBlock, &payload[i], 16);
        aesEncryptBlock(inBlock, outBlock, roundKey);
        memcpy(&cipher[i], outBlock, 16);
    }

    string fullSecret = cipher + "###END###";
    vector<int> bits;
    for (size_t i = 0; i < fullSecret.size(); i++)
        for (int b = 7; b >= 0; b--) bits.push_back((fullSecret[i] >> b) & 1);

    if (bits.size() > pixelData.size()) { cout << "[!] Image too small.\n"; return; }

    size_t bitIndex = 0;
    for (int y = 0; y < height && bitIndex < bits.size(); y++)
        for (int x = 0; x < dib.biWidth * 3 && bitIndex < bits.size(); x++) {
            int idx = y * rowSize + x;
            pixelData[idx] = (pixelData[idx] & 0xFE) | bits[bitIndex++];
        }

    ofstream out(outputFile.c_str(), ios::binary);
    out.write((char*)&bmp, sizeof(bmp));
    out.write((char*)&dib, sizeof(dib));
    out.write((char*)pixelData.data(), pixelData.size());
    out.close();
    cout << "[+] AES-encrypted watermark hidden in: " << outputFile << endl;
}

void extractInvisibleWatermark(const string& stegoFile, const string& keyStr) {
    ifstream in(stegoFile.c_str(), ios::binary);
    if (!in) { cout << "[!] Cannot open file.\n"; return; }
    BMPHeader bmp; DIBHeader dib;
    in.read((char*)&bmp, sizeof(bmp));
    in.read((char*)&dib, sizeof(dib));
    int rowSize = (dib.biWidth * 3 + 3) & (~3);
    int height = abs(dib.biHeight);
    vector<byte> pixelData(rowSize * height);
    in.read((char*)pixelData.data(), pixelData.size());
    in.close();

    string bitsStr = "";
    for (int y = 0; y < height; y++)
        for (int x = 0; x < dib.biWidth * 3; x++)
            bitsStr += (pixelData[y * rowSize + x] & 1) ? '1' : '0';

    string cipherPlusDelim = "";
    for (size_t i = 0; i + 8 <= bitsStr.size(); i += 8) {
        char c = 0;
        for (int j = 0; j < 8; j++) c = (char)((c << 1) | (bitsStr[i+j] - '0'));
        cipherPlusDelim += c;
        if (cipherPlusDelim.size() >= 9 &&
            cipherPlusDelim.substr(cipherPlusDelim.size() - 9) == "###END###") {
            cipherPlusDelim = cipherPlusDelim.substr(0, cipherPlusDelim.size() - 9);
            break;
        }
    }

    if (cipherPlusDelim.empty() || cipherPlusDelim.size() % 16 != 0) {
        cout << "[!] Extraction failed or image tampered.\n";
        return;
    }

    byte key[16];
    memset(key, 0, 16);
    for (size_t i = 0; i < keyStr.size() && i < 16; i++) key[i] = (byte)keyStr[i];
    byte roundKey[176];
    keyExpansion(key, roundKey);

    string payload;
    payload.resize(cipherPlusDelim.size());
    for (size_t i = 0; i < cipherPlusDelim.size(); i += 16) {
        byte inBlock[16], outBlock[16];
        memcpy(inBlock, &cipherPlusDelim[i], 16);
        aesDecryptBlock(inBlock, outBlock, roundKey);
        memcpy(&payload[i], outBlock, 16);
    }

    if (payload.empty()) { cout << "[!] Decryption failed.\n"; return; }
    unsigned char padLen = (unsigned char)payload[payload.size() - 1];
    if (padLen > 0 && padLen <= 16 && padLen <= payload.size())
        payload = payload.substr(0, payload.size() - padLen);

    if (payload.size() < 4) { cout << "[!] Decryption failed.\n"; return; }

    unsigned int embeddedHash = bytesToUint(payload.substr(0, 4));
    string secretText = payload.substr(4);
    unsigned int computedHash = crc32(secretText);

    if (embeddedHash == computedHash) {
        cout << "[+] INTEGRITY OK (CRC32: " << hex << embeddedHash << dec << ")\n";
        cout << "[+] Extracted hidden watermark: " << secretText << endl;
    } else {
        cout << "[!] INTEGRITY FAILURE / WRONG KEY!\n";
    }
}

int main() {
    int choice;
    string file, outFile, text, key;
    while (true) {
        cout << "\n=== SECURE IMAGE WATERMARKING (AES-128 + LSB + CRC32) ===\n";
        cout << "1. Add Visible Text Watermark\n";
        cout << "2. Hide Encrypted Invisible Watermark\n";
        cout << "3. Extract & Decrypt Invisible Watermark\n";
        cout << "4. Exit\n";
        cout << "Choice: ";
        cin >> choice; cin.ignore();

        if (choice == 1) {
            cout << "Input BMP (e.g. original.bmp): "; getline(cin, file);
            cout << "Output BMP (e.g. visible.bmp): "; getline(cin, outFile);
            cout << "Visible Text (UPPERCASE, e.g. OWNER:BEIS6B): "; getline(cin, text);
            addVisibleWatermark(file, outFile, text);
        } else if (choice == 2) {
            cout << "Input BMP (e.g. original.bmp): "; getline(cin, file);
            cout << "Output BMP (e.g. hidden.bmp): "; getline(cin, outFile);
            cout << "Secret Owner Text: "; getline(cin, text);
            cout << "AES Key (up to 16 chars, e.g. NUST2026): "; getline(cin, key);
            hideInvisibleWatermark(file, outFile, text, key);
        } else if (choice == 3) {
            cout << "Hidden BMP (e.g. hidden.bmp): "; getline(cin, file);
            cout << "AES Key: "; getline(cin, key);
            extractInvisibleWatermark(file, key);
        } else break;
    }
    return 0;
}

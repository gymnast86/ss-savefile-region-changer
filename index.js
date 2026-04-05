/**
 * NOTE: AI was used in the creation of this script for the cryptography that the Web Crypto API and CryptoJS could not handle.
 * An AI was fed the ECDSA signing implementation used for exporting wii saves in dolphin emulator and converted it to javascript.
 * Sections of code that were AI Generated are marked.
 * 
 * Reference: https://github.com/dolphin-emu/dolphin/blob/master/Source/Core/Common/Crypto/ec.cpp#L222
 */

const SAVE_FILE_SIZE = 0x1F200;

const AES_KEY = CryptoJS.enc.Hex.parse("ab01b9d8e1622b08afbad84dbfc2a55d");
const MAIN_IV = CryptoJS.enc.Hex.parse("216712e6aa1f689f95c5a22324dc6a98");
const MD5_BLANKER = new Uint8Array([0x0E, 0x65, 0x37, 0x81, 0x99, 0xBE, 0x45, 0x17, 0xAB, 0x06, 0xEC, 0x22, 0x45, 0x1A, 0x57, 0x93]);

// Keys used for ECDSA signing
const AP_PRIV = new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
const SIGNATURE_END_MAGIC =  new Uint8Array([0x2F, 0x53, 0x69, 0x69]);
const DEFAULT_PRIVATE_KEY = new Uint8Array([
                          0x00, 0xAB, 0xEE, 0xC1, 0xDD, 0xB4, 0xA6, 0x16, 0x6B, 0x70, 0xFD, 0x7E, 0x56, 0x67, 0x70,
                          0x57, 0x55, 0x27, 0x38, 0xA3, 0x26, 0xC5, 0x46, 0x16, 0xF7, 0x62, 0xC9, 0xED, 0x73, 0xF2]);
const DEFAULT_SIGNATURE = new Uint8Array([
                          0x00, 0xD8, 0x81, 0x63, 0xB2, 0x00, 0x6B, 0x0B, 0x54, 0x82, 0x88, 0x63, 0x81, 0x1C, 0x00, 
                          0x71, 0x12, 0xED, 0xB7, 0xFD, 0x21, 0xAB, 0x0E, 0x50, 0x0E, 0x1F, 0xBF, 0x78, 0xAD, 0x37,
                          0x00, 0x71, 0x8D, 0x82, 0x41, 0xEE, 0x45, 0x11, 0xC7, 0x3B, 0xAC, 0x08, 0xB6, 0x83, 0xDC,
                          0x05, 0xB8, 0xA8, 0x90, 0x1F, 0xA8, 0x2A, 0x0E, 0x4E, 0x76, 0xEF, 0x44, 0x72, 0x99, 0xF8]);
const DEFAULT_DEVICE_ID = new Uint8Array([0x30, 0x34, 0x30, 0x33, 0x61, 0x63, 0x36, 0x38]);
const DEFAULT_KEY_ID = new Uint8Array([0x6A, 0xAB, 0x8C, 0x59]);

// Banner text for savefiles
const AMERICAS_AND_EUROPE_BANNER_TEXT =  new Uint8Array([
                          0x00, 0x5A, 0x00, 0x65, 0x00, 0x6C, 0x00, 0x64, 0x00, 0x61, 0x00, 0x3A, 0x00, 0x20, 0x00, 0x53, 0x00, 
                          0x6B, 0x00, 0x79, 0x00, 0x77, 0x00, 0x61, 0x00, 0x72, 0x00, 0x64, 0x00, 0x20, 0x00, 0x53, 0x00, 0x77, 
                          0x00, 0x6F, 0x00, 0x72, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, 0x00, 0x20, 
                          0x00, 0x73, 0x00, 0x74, 0x00, 0x6F, 0x00, 0x72, 0x00, 0x79, 0x00, 0x20, 0x00, 0x6F, 0x00, 0x66, 0x00, 
                          0x20, 0x00, 0x4C, 0x00, 0x69, 0x00, 0x6E, 0x00, 0x6B, 0x00, 0x20, 0x00, 0x61, 0x00, 0x6E, 0x00, 0x64, 
                          0x00, 0x20, 0x00, 0x5A, 0x00, 0x65, 0x00, 0x6C, 0x00, 0x64, 0x00, 0x61, 0x00, 0x2E]);

const bannerText = new Map([
    ["E", AMERICAS_AND_EUROPE_BANNER_TEXT],
    ["P", AMERICAS_AND_EUROPE_BANNER_TEXT],
    ["J", new Uint8Array([0x30, 0xBC, 0x30, 0xEB, 0x30, 0xC0, 0x30, 0x6E, 0x4F, 0x1D, 0x8A, 0xAC, 0x00, 0x20, 0x30, 0xB9, 0x30, 
                          0xAB, 0x30, 0xA4, 0x30, 0xA6, 0x30, 0xA9, 0x30, 0xFC, 0x30, 0xC9, 0x30, 0xBD, 0x30, 0xFC, 0x30, 0xC9, 
                          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x59, 0x27, 0x30, 0x44,
                          0x30, 0x6A, 0x30, 0x8B, 0x5B, 0xBF, 0x54, 0x7D, 0x30, 0x92, 0x80, 0xCC, 0x8C, 0xA0, 0x30, 0x46, 0x30,
                          0xBC, 0x30, 0xEB, 0x30, 0xC0, 0x30, 0x68, 0x30, 0xEA, 0x30, 0xF3, 0x30, 0xAF, 0x30, 0x6E, 0x72, 0x69,
                          0x8A, 0x9E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])],
    ["K", AMERICAS_AND_EUROPE_BANNER_TEXT], // update when I get a Korean savefile. Make sure that banner text length matches other versions
]);

/* --- START AI GENERATED CODE --- */

/**

SECTION 1: BIG NUMBER (BN) MODULAR ARITHMETIC

These functions operate on Uint8Array(30) modulo ec_N.
*/

function bn_compare(a, b) {
    for (let i = 0; i < 30; i++) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

function bn_sub_modulus(a, N) {
    let c = 0;
    for (let i = 29; i >= 0; i--) {
        let dig = N[i] + c;
        c = a[i] < dig ? 1 : 0;
        a[i] = (a[i] - dig) & 0xFF;
    }
}

function bn_add(d, a, b, N) {
    let c = 0;
    const res = new Uint8Array(30);
    for (let i = 29; i >= 0; i--) {
        let dig = a[i] + b[i] + c;
        c = dig >= 0x100 ? 1 : 0;
        res[i] = dig & 0xFF;
    }
    if (c || bn_compare(res, N) >= 0) {
        bn_sub_modulus(res, N);
    }
    d.set(res);
}

function bn_mul(d, a, b, N) {
    const res = new Uint8Array(30);
    for (let i = 0; i < 30; i++) {
        for (let mask = 0x80; mask !== 0; mask >>= 1) {
            bn_add(res, res, res, N);
            if ((a[i] & mask) !== 0) {
                bn_add(res, res, b, N);
            }
        }
    }
    d.set(res);
}

function bn_exp(d, a, N, e) {
    const t = new Uint8Array(30);
    const res = new Uint8Array(30);
    res[29] = 1; // bn_zero + 1

    for (let i = 0; i < 30; i++) {
        for (let mask = 0x80; mask !== 0; mask >>= 1) {
            bn_mul(t, res, res, N);
            if ((e[i] & mask) !== 0) {
                bn_mul(res, t, a, N);
            } else {
                res.set(t);
            }
        }
    }
    d.set(res);
}

/**

Performs modular inversion using Fermat's Little Theorem: a^(N-2) mod N

Only valid if N is prime.
*/
function bn_inv(d, a, N) {
    const exponent = new Uint8Array(N);
    const two = new Uint8Array(30);
    two[29] = 2;
    exponent.set(N);
    bn_sub_modulus(exponent, two);
    bn_exp(d, a, N, exponent);
}

/**

SECTION 2: BINARY FIELD ELEMENT (ELT) & POINT ARITHMETIC

Used for curve operations y^2 + xy = x^3 + x + b
*/

const SQUARE_TABLE = [
    0x00, 0x01, 0x04, 0x05, 0x10, 0x11, 0x14, 0x15,
    0x40, 0x41, 0x44, 0x45, 0x50, 0x51, 0x54, 0x55
];

const EC_N = new Uint8Array([
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0xe9, 0x74, 0xe7, 0x2f,
    0x8a, 0x69, 0x22, 0x03, 0x1d, 0x26, 0x03, 0xcf, 0xe0, 0xd7
]);

class Elt {
    constructor(data) {
        this.data = data ? new Uint8Array(data) : new Uint8Array(30);
    }

    isZero() { return this.data.every(b => b === 0); }

    add(other) {
        const d = new Uint8Array(30);
        for (let i = 0; i < 30; i++) d[i] = this.data[i] ^ other.data[i];
        return new Elt(d);
    }

    mulX() {
        let carry = this.data[0] & 1;
        let x = 0;
        for (let i = 0; i < 29; i++) {
            let y = this.data[i + 1];
            this.data[i] = x ^ (y >> 7);
            x = (y << 1) & 0xFF;
        }
        this.data[29] = x ^ carry;
        this.data[20] ^= (carry << 2);
    }

    multiply(other) {
        let d = new Elt();
        let i = 0;
        let mask = 0x01; // Matches C++: u8 mask = 1;

        for (let n = 0; n < 233; n++) {
            // 1. Shift the existing accumulator (Field multiplication by x)
            d.mulX();

            // 2. Check if the current bit of 'this' (a) is set
            // Note: The C++ code uses (a.data[i] & mask)
            if ((this.data[i] & mask) !== 0) {
                d = d.add(other);
            }

            // 3. Update the mask exactly like the C++ logic
            mask >>= 1; // mask >>= 1;
            if (mask === 0) {
                mask = 0x80; // mask = 0x80;
                i++;         // i++;
            }
        }
        return d;
    }

    square() {
        const wide = new Uint8Array(60);
        for (let i = 0; i < 30; i++) {
            wide[2 * i] = SQUARE_TABLE[this.data[i] >> 4];
            wide[2 * i + 1] = SQUARE_TABLE[this.data[i] & 15];
        }
        for (let i = 0; i < 30; i++) {
            let x = wide[i];
            wide[i + 19] ^= (x >> 7);
            wide[i + 20] ^= (x << 1) & 0xFF;
            wide[i + 29] ^= (x >> 1);
            wide[i + 30] ^= (x << 7) & 0xFF;
        }
        let x = wide[30] & ~1;
        wide[49] ^= (x >> 7);
        wide[50] ^= (x << 1) & 0xFF;
        wide[59] ^= (x >> 1);
        wide[30] &= 1;
        return new Elt(wide.slice(30, 60));
    }

    itohTsujii(b, j) {
        let t = new Elt(this.data);

        // Perform j squarings
        while (j--) {
            t = t.square();
        }

        // Return t * b using our corrected MSB-first multiply
        return t.multiply(b);
    }

    inv() {
        // Addition chain to reach 2^233 - 2
        let t = this.itohTsujii(this, 1);
        let s = t.itohTsujii(this, 1);
        t = s.itohTsujii(s, 3);
        s = t.itohTsujii(this, 1);
        t = s.itohTsujii(s, 7);
        s = t.itohTsujii(t, 14);
        t = s.itohTsujii(this, 1);
        s = t.itohTsujii(t, 29);
        t = s.itohTsujii(s, 58);
        s = t.itohTsujii(t, 116);

        // Final squaring to complete the inversion
        return s.square();
    }
}

class Point {
    constructor(x, y) {
        this.x = x || new Elt();
        this.y = y || new Elt();
    }

    isZero() { return this.x.isZero() && this.y.isZero(); }

    double() {
        if (this.x.isZero()) return new Point();
        const s = this.y.multiply(this.x.inv()).add(this.x);
        let rx = s.square().add(s);
        rx.data[29] ^= 1;
        const ry = s.multiply(rx).add(rx).add(this.x.square());
        return new Point(rx, ry);
    }

    add(other) {
        if (this.isZero()) return other;
        if (other.isZero()) return this;
        const u = this.x.add(other.x);
        if (u.isZero()) {
            if (this.y.add(other.y).isZero()) return this.double();
            return new Point();
        }
        const s = this.y.add(other.y).multiply(u.inv());
        let t = s.square().add(s).add(other.x);
        t.data[29] ^= 1;

        let rx = t.add(this.x);
        const ry = s.multiply(t).add(this.y).add(rx);
        return new Point(rx, ry);
    }
}

const EC_G = new Point(
    new Elt([0x00, 0xfa, 0xc9, 0xdf, 0xcb, 0xac, 0x83, 0x13, 0xbb, 0x21, 0x39, 0xf1, 0xbb, 0x75, 0x5f, 0xef, 0x65, 0xbc, 0x39, 0x1f, 0x8b, 0x36, 0xf8, 0xf8, 0xeb, 0x73, 0x71, 0xfd, 0x55, 0x8b]),
    new Elt([0x01, 0x00, 0x6a, 0x08, 0xa4, 0x19, 0x03, 0x35, 0x06, 0x78, 0xe5, 0x85, 0x28, 0xbe, 0xbf, 0x8a, 0x0b, 0xef, 0xf8, 0x67, 0xa7, 0xca, 0x36, 0x71, 0x6f, 0x7e, 0x01, 0xf8, 0x10, 0x52])
);

function pointMul(scalar, basePoint) {
    let d = new Point();
    for (let i = 0; i < 30; i++) {
        for (let mask = 0x80; mask !== 0; mask >>= 1) {
            d = d.double();
            if ((scalar[i] & mask) !== 0) {
                d = d.add(basePoint);
            }
        }
    }
    return d;
}

function sign(key, hash) {
    const e = new Uint8Array(30);
    e.set(hash, 10);

    // Static value used for testing
    // const m = new Uint8Array([0x00,
    //           0x01,
    //           0x14,
    //           0xb0,
    //           0xb7,
    //           0x01,
    //           0x00,
    //           0x00,
    //           0x10,
    //           0x63,
    //           0x67,
    //           0xf1,
    //           0xf6,
    //           0x7f,
    //           0x00,
    //           0x00,
    //           0x00,
    //           0x00,    0x00, 0x00,
    //           0x00, 0x00, 0x08, 0x00, 0x40, 0x01, 0x14, 0xb0, 0xb7, 0x01]);
    const m = new Uint8Array(30);
    do {
        crypto.getRandomValues(m);
        m[0] &= 1;
    } while (bn_compare(m, EC_N) >= 0);

    // r = (m * G).x
    const R_point = pointMul(m, EC_G);
    const r = new Uint8Array(R_point.x.data);
    if (bn_compare(r, EC_N) >= 0) 
        bn_sub_modulus(r, EC_N);

    // kk = key (mod N)
    const kk = new Uint8Array(30);
    kk.set(key);
    if (bn_compare(kk, EC_N) >= 0) 
        bn_sub_modulus(kk, EC_N);

    // s = m^-1 * (e + r*k) (mod N)
    const s = new Uint8Array(30);
    const tmp = new Uint8Array(30);
    const minv = new Uint8Array(30);

    bn_mul(tmp, r, kk, EC_N);      // tmp = r * k
    bn_add(kk, tmp, e, EC_N);       // kk = (r * k) + e
    bn_inv(minv, m, EC_N);         // minv = m^-1
    bn_mul(s, minv, kk, EC_N);     // s = m^-1 * kk

    const signature = new Uint8Array(60);
    signature.set(r, 0);
    signature.set(s, 30);
    return signature;
}

function bufferToHex(buffer) {
    const uint8 = new Uint8Array(buffer);
    let hex = '';
    for (let i = 0; i < uint8.length; i++) {
        const h = uint8[i].toString(16);
        hex += h.length === 1 ? '0' + h : h;
    }
    return hex;
}

function wordArrayToUint8Array(wordArray) {
    const words = wordArray.words;
    const sigBytes = wordArray.sigBytes;
    const u8 = new Uint8Array(sigBytes);
    for (let i = 0; i < sigBytes; i++) {
        u8[i] = (words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
    }
    return u8;
}

/* --- END AI GENERATED CODE --- */

function decrypt(buffer, iv, key, padding) {
    // Convert to CryptoJS WordArray
    let wordArray = CryptoJS.lib.WordArray.create(buffer);

    // Decrypt with NoPadding
    wordArray = CryptoJS.AES.decrypt(
        { ciphertext: wordArray },
        key,
        {
            iv: iv,
            mode: CryptoJS.mode.CBC,
            padding: padding
        }
    );

    // Convert to Uint8Array
    return wordArrayToUint8Array(wordArray);
}

function encrypt(buffer, iv, key, padding) {
    // Convert to CryptoJS WordArray
    let wordArray = CryptoJS.lib.WordArray.create(buffer);

    // Encrypt with NoPadding
    let encryptResult = CryptoJS.AES.encrypt(
        wordArray,
        key,
        {
            iv: iv,
            mode: CryptoJS.mode.CBC,
            padding: padding
        }
    );

    // Convert to Uint8Array
    return wordArrayToUint8Array(encryptResult.ciphertext);
}

function privToPub(key) {
    const data = pointMul(key, EC_G);
    let result = new Uint8Array(60);
    result.set(data.x.data);
    result.set(data.y.data, 30);
    return result;
}

document.getElementById('processBtn').addEventListener('click', async () => {
    const selectedRegion = document.querySelector('input[name="region"]:checked');
    if (!selectedRegion) {
        return;
    }

    // Get region character as number
    const encoder = new TextEncoder();
    const regionCharacter = encoder.encode(selectedRegion.value)[0];

    const fileInput = document.getElementById('uploadSaveFile');
    if (!fileInput.files.length) return;

    const saveFile = fileInput.files[0];
    
    // Read the file
    const saveFileBytes = await saveFile.arrayBuffer();

    // Get specific sections that need modifying/viewing
    let entireFileView = new Uint8Array(saveFileBytes);
    let headerBuffer = saveFileBytes.slice(0, 0xF0C0);
    let headerView = new Uint8Array(saveFileBytes, 0, 0xF0C0);
    let bkHeaderView = new Uint8Array(saveFileBytes, 0xF0C0, 0x80);

    // The offset of wiiking2.sav can be different depending on how the files are ordered
    let wiiking2Offset = 0xF1C0;
    let wiiking2Size = 0xFC00;
    // Check if the first letter of the first filename is not 'w'
    if (entireFileView[0xF14B] != 0x77) // != 'w'
        // If it isn't, then wiiking2.sav is the second file and is 0x100 bytes further down
        wiiking2Offset += 0x100;

    let wiiking2Buffer = saveFileBytes.slice(wiiking2Offset, wiiking2Offset + wiiking2Size);
    let wiiking2View = new Uint8Array(saveFileBytes, wiiking2Offset, wiiking2Size);
    let wiiking2IV = CryptoJS.enc.Hex.parse(bufferToHex(saveFileBytes.slice(wiiking2Offset - 0x30, wiiking2Offset - 0x20)));
    let dataToSign = new Uint8Array(saveFileBytes, 0xF0C0, 0xFE00);
    let dataSignatureView = new Uint8Array(saveFileBytes, 0x1EEC0, 0x3C);
    let dataSignatureMagicView = new Uint8Array(saveFileBytes, 0x1EEFC, 0x4);
    let deviceSignatureView = new Uint8Array(saveFileBytes, 0x1EF04, 0x3C);
    let deviceKeyIdView = new Uint8Array(saveFileBytes, 0x1F004, 0x4);
    let devicePublicKeyView = new Uint8Array(saveFileBytes, 0x1F008, 0x3C);
    let certSignatureView = new Uint8Array(saveFileBytes, 0x1F084, 0x3C);
    let certPublicKeyView = new Uint8Array(saveFileBytes, 0x1F188, 0x3C);
    let certToSign = new Uint8Array(saveFileBytes, 0x1F100, 0x100);

    // Header modifications
    // Decrypt Header
    let decryptedHeader = decrypt(headerBuffer, MAIN_IV, AES_KEY, CryptoJS.pad.NoPadding);
    // Set region in header
    decryptedHeader[7] = regionCharacter;
    // Set banner text
    decryptedHeader.set(bannerText.get(selectedRegion.value), 0x40);
    // Apply blanker
    decryptedHeader.set(MD5_BLANKER, 0xE);
    // Calculate full MD5 of header and reapply it
    const md5 = wordArrayToUint8Array(CryptoJS.MD5(CryptoJS.lib.WordArray.create(decryptedHeader)));
    decryptedHeader.set(md5, 0xE);
    // Encrypt Header and set data back in original buffer
    headerView.set(encrypt(decryptedHeader, MAIN_IV, AES_KEY, CryptoJS.pad.NoPadding));

    // BkHeader modifications
    // Set region in bkHeader
    bkHeaderView[0x67] = regionCharacter;

    // wiiking2.sav modifications
    // Decrypt wiiking2.sav
    let decryptedWiiking2 = decrypt(wiiking2Buffer, wiiking2IV, AES_KEY, CryptoJS.pad.NoPadding);
    // Set region in wiiking2.sav
    decryptedWiiking2[3] = regionCharacter;
    // Encrypt wiiking2 and set data back in original buffer
    wiiking2View.set(encrypt(decryptedWiiking2, wiiking2IV, AES_KEY, CryptoJS.pad.NoPadding));

    // Sign updated data
    // Apparently data digest happens twice?
    let dataSHA1 = await window.crypto.subtle.digest("SHA-1", dataToSign);
    dataSHA1 = await window.crypto.subtle.digest("SHA-1", dataSHA1);

    const signature = sign(AP_PRIV, new Uint8Array(dataSHA1));
    dataSignatureView.set(signature);
    dataSignatureMagicView.set(SIGNATURE_END_MAGIC);

    // Write device defaults
    deviceSignatureView.set(DEFAULT_SIGNATURE);
    // Device id
    entireFileView.set(DEFAULT_DEVICE_ID, 0x1EFC6);
    entireFileView.set(DEFAULT_DEVICE_ID, 0x1F11D);
    // default key id
    deviceKeyIdView.set(DEFAULT_KEY_ID);
    devicePublicKeyView.set(privToPub(DEFAULT_PRIVATE_KEY));

    // Set signing key
    certPublicKeyView.set(privToPub(AP_PRIV));
    // Resign AP Certificate
    let certSHA = await window.crypto.subtle.digest("SHA-1", certToSign);
    const certSignature = sign(DEFAULT_PRIVATE_KEY, new Uint8Array(certSHA));
    certSignatureView.set(certSignature);

    /* --- START AI GENERATED CODE --- */

    // Create a new Blob (Binary Large Object)
    const blob = new Blob([saveFileBytes], { type: 'text/plain' });

    // Trigger Download
    const url = URL.createObjectURL(blob);
    const downloadLink = document.getElementById('downloadLink');
    
    downloadLink.href = url;
    downloadLink.download = `SOU${selectedRegion.value}-${saveFile.name}`;
    downloadLink.click();

    // Cleanup memory
    URL.revokeObjectURL(url);

    /* --- END AI GENERATED CODE --- */
});

function greyOutButtons() {
    document.querySelectorAll('[name="region"]').forEach(element => {
        element.disabled = true;
        element.checked = false;
    });
    document.getElementById('processBtn').disabled = true;
}

document.getElementById('uploadSaveFile').addEventListener('change', async () => {
    // Get uploaded file
    const fileInput = document.getElementById('uploadSaveFile');

    // Pre-emptively grey out radio buttons
    greyOutButtons();

    // Reset detected region
    let detectedRegionDisplay = document.getElementById("detectedRegionLabel");
    detectedRegionDisplay.innerHTML = "Detected Region: ";

    // If no file or more than one file is uploaded, grey out all radio buttons
    if (fileInput.files.length != 1) {
        // Clear file list
        fileInput.value = '';
        if (fileInput.files.length > 1) {
            alert("Please only select one save file");
        }

        return;
    }

    // Check to make sure file is proper length
    const saveFile = fileInput.files[0];
    const saveFileBytes = await saveFile.arrayBuffer();
    const saveFileView = new Uint8Array(saveFileBytes);
    if (saveFileView.length != SAVE_FILE_SIZE) {
        // Clear file list
        fileInput.value = '';
        alert("This does not appear to be a Skyward Sword save file as it is the wrong size.");
        return;
    }

    // Check for the region in the BkHeader
    let regionCharacter = String.fromCharCode(saveFileView[0xF127]);
    switch (regionCharacter) {
        case 'E':
        case 'P':
        case 'J':
        case 'K':
            // Set detected region
            document.querySelectorAll('label').forEach(label => {
                if (label.htmlFor == regionCharacter) {
                    detectedRegionDisplay.innerHTML += label.innerHTML;
                }
            });
            // Enable radio buttons (except for detected region)
            document.querySelectorAll('[name="region"]').forEach(radioButton => {
                if (radioButton.value != regionCharacter) {
                    radioButton.disabled = false;
                }
            });
            break;
        default:
            // Clear file list
            fileInput.value = '';
            alert("Region could not be detected from this savefile. It may be corrupted.");
            return;
    }

});

document.addEventListener('click', (event) => {
    if (event.target.name == 'region') {
        document.getElementById('processBtn').disabled = false;
    }
})
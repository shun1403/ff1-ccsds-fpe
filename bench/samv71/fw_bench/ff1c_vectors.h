/* ff1c_vectors.h — xcheck vectors 가 ns3::ff1nist::Ff1EncryptDigits(radix 2, n 27, key 2B7E151628AED2A6ABF7158809CF4F3C) 로 만든 참조값. 고치지 말 것 */
#define FF1C_NVEC 32
static const uint32_t ff1c_vec_empty[FF1C_NVEC][3] = {   /* {k, x, E(x)} */
    {0, 0x0640101, 0x4688736},
    {1, 0x0c80102, 0x1795dcc},
    {2, 0x12c0103, 0x30672cd},
    {3, 0x1900104, 0x4dd9b48},
    {4, 0x1f40105, 0x48bb788},
    {5, 0x2580106, 0x58a0f9e},
    {6, 0x2bc0107, 0x59ee91a},
    {7, 0x3200108, 0x3681136},
    {8, 0x3840109, 0x1c3da9d},
    {9, 0x3e8010a, 0x318a62f},
    {10, 0x44c020b, 0x03f0747},
    {11, 0x4b0020c, 0x4e07410},
    {12, 0x514020d, 0x0451ade},
    {13, 0x578020e, 0x2d94624},
    {14, 0x5dc020f, 0x6848e6e},
    {15, 0x6400210, 0x6c935a6},
    {16, 0x6a40211, 0x45570b6},
    {17, 0x7080212, 0x7a7ee38},
    {18, 0x76c0213, 0x2c13a36},
    {19, 0x7d00214, 0x1a4816d},
    {20, 0x0640315, 0x02d3462},
    {21, 0x0c80316, 0x39fbd0b},
    {22, 0x12c0317, 0x7c48852},
    {23, 0x1900318, 0x2ad45b5},
    {24, 0x133b485, 0x28b45be},
    {25, 0x7897ecc, 0x421ec15},
    {26, 0x4c7d040, 0x0d2f9ec},
    {27, 0x79c45d1, 0x2216db1},
    {28, 0x72ec7df, 0x3f3421b},
    {29, 0x330bb4f, 0x28a56d3},
    {30, 0x64cfa3f, 0x1304bc7},
    {31, 0x22d33cf, 0x7212e07},
};
static const uint32_t ff1c_vec_tw8[FF1C_NVEC][3] = {   /* {k, x, E(x)} */
    {0, 0x0640101, 0x61e8ca3},
    {1, 0x0c80102, 0x4ad6c06},
    {2, 0x12c0103, 0x100d9be},
    {3, 0x1900104, 0x0eba8db},
    {4, 0x1f40105, 0x5b957f5},
    {5, 0x2580106, 0x35cd40c},
    {6, 0x2bc0107, 0x602b16c},
    {7, 0x3200108, 0x7001a0d},
    {8, 0x3840109, 0x081486a},
    {9, 0x3e8010a, 0x2b5d982},
    {10, 0x44c020b, 0x056ab72},
    {11, 0x4b0020c, 0x2be2029},
    {12, 0x514020d, 0x707e620},
    {13, 0x578020e, 0x60bc038},
    {14, 0x5dc020f, 0x3cbf29d},
    {15, 0x6400210, 0x53bd356},
    {16, 0x6a40211, 0x048c472},
    {17, 0x7080212, 0x0a283d4},
    {18, 0x76c0213, 0x044fc4f},
    {19, 0x7d00214, 0x23e2a82},
    {20, 0x0640315, 0x2a1730e},
    {21, 0x0c80316, 0x732444f},
    {22, 0x12c0317, 0x14d3e60},
    {23, 0x1900318, 0x41fe451},
    {24, 0x133b485, 0x005783b},
    {25, 0x7897ecc, 0x49d2c15},
    {26, 0x4c7d040, 0x0038791},
    {27, 0x79c45d1, 0x4efd1b3},
    {28, 0x72ec7df, 0x019def9},
    {29, 0x330bb4f, 0x5e5190b},
    {30, 0x64cfa3f, 0x6ffdc34},
    {31, 0x22d33cf, 0x1d4f13f},
};
#define FF1C_CHK_TW0_100K 0xa5a06d70dc556f61ull
#define FF1C_CHK_TW0_10K  0x3fc4dddb9e960851ull
#define FF1C_CHK_TW8_100K 0xaa07ea75b5d2ab69ull
#define FF1C_CHK_TW8_10K  0xda98151c7899e145ull
#define FF1C_CHK_CTR128 0xe5ca6e62646f9e87ull
#define FF1C_CHK_GCM128 0x13f8a505aef44c1aull
#define FF1C_FULL_TW0 0xa580db4e087e4665ull   /* xcheck full: 2^27, 빈 트윅 */
#define FF1C_FULL_TWFIX 0xf4848a5a974489e1ull /* xcheck full: 2^27, 트윅 0123456789ABCDEF */
#define FF1C_CHK_CMAC128 0xc3a6a4c124f6cee2ull       /* k < 16 (게이트) */
#define FF1C_CHK_CMAC128_100K 0xf8999a77ec8db4c2ull
#define FF1C_CHK_CMAC128_10K  0x20b5a27ff6a514e2ull
#define FF1C_CHK_CMAC120_128 0x72a93260ce0803c9ull       /* k < 16 (게이트) */
#define FF1C_CHK_CMAC120_128_100K 0x66ce86c893bd3d0aull
#define FF1C_CHK_CMAC120_128_10K  0x064ee6527b058be4ull
/* AES-256 키 2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94 */
static const uint32_t ff1c_vec256_tw8[FF1C_NVEC][3] = {   /* {k, x, E(x)}, 트윅 tweak8(k) */
    {0, 0x0640101, 0x057ca43},
    {1, 0x0c80102, 0x1b6a47c},
    {2, 0x12c0103, 0x196c191},
    {3, 0x1900104, 0x08a9667},
    {4, 0x1f40105, 0x6ba6000},
    {5, 0x2580106, 0x5d31766},
    {6, 0x2bc0107, 0x42c48f7},
    {7, 0x3200108, 0x07c146d},
    {8, 0x3840109, 0x211243c},
    {9, 0x3e8010a, 0x33275ad},
    {10, 0x44c020b, 0x58c4a64},
    {11, 0x4b0020c, 0x2686bbf},
    {12, 0x514020d, 0x703b9f6},
    {13, 0x578020e, 0x5ced8ef},
    {14, 0x5dc020f, 0x32acd91},
    {15, 0x6400210, 0x5fb57b9},
    {16, 0x6a40211, 0x45ef74a},
    {17, 0x7080212, 0x66e6024},
    {18, 0x76c0213, 0x144c050},
    {19, 0x7d00214, 0x2aac134},
    {20, 0x0640315, 0x6f9879f},
    {21, 0x0c80316, 0x585a934},
    {22, 0x12c0317, 0x72b6d24},
    {23, 0x1900318, 0x42052e4},
    {24, 0x133b485, 0x5d3e3e7},
    {25, 0x7897ecc, 0x0e6cbea},
    {26, 0x4c7d040, 0x784cb52},
    {27, 0x79c45d1, 0x164fdbf},
    {28, 0x72ec7df, 0x5804ecd},
    {29, 0x330bb4f, 0x3b1361a},
    {30, 0x64cfa3f, 0x7be941b},
    {31, 0x22d33cf, 0x39e0c45},
};
#define FF1C_CHK256_TW0_100K 0x2390734083e89dd6ull
#define FF1C_CHK256_TW0_10K  0xb4e1bf93c98eb8e0ull
#define FF1C_CHK256_TW8_100K 0xd50f74f4aea67c9eull
#define FF1C_CHK256_TW8_10K  0xde5787ba92b287ccull
#define FF1C_CHK_CTR256 0x8399a79cd3c6f02aull
#define FF1C_CHK_GCM256 0x477b7fd848e28561ull
#define FF1C_CHK_CMAC256 0x34bb6469fca078f4ull       /* k < 16 (게이트) */
#define FF1C_CHK_CMAC256_100K 0x64e1012b226b36c8ull
#define FF1C_CHK_CMAC256_10K  0x20c8d86862d949deull

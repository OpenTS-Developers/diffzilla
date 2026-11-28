// Synthetic legacy-C++ observation input. Compile and inspect; never execute.
extern "C" { extern volatile int replica_effects; }
struct ReplicaPayload {
    unsigned char tag;
    volatile int value;
    ReplicaPayload(int n) : tag(0x7f), value(n) { ++replica_effects; }
    ~ReplicaPayload() { replica_effects += value; }
    int read() const { return tag + value; }
};
#ifdef REPLICA_SINGLE
extern const double replica_scalar;
extern const unsigned char replica_blob[8];
extern const ReplicaPayload replica_payload;
#else
static const double replica_scalar = 1.25;
static const unsigned char replica_blob[8] = {'A', 0, 'B', 0, 0xff, 0, 0, 0};
static const ReplicaPayload replica_payload(7);
#endif

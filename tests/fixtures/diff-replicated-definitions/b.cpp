#include "replicated.hpp"
static const ReplicaPayload unrelated_payload_b(17);
extern "C" const double* scalar_b() { return &replica_scalar; }
extern "C" const unsigned char* blob_b() { return replica_blob; }
extern "C" const ReplicaPayload* payload_b() { return &replica_payload; }
extern "C" int read_b() { return replica_payload.read() + unrelated_payload_b.read(); }

#include "replicated.hpp"
static const ReplicaPayload unrelated_payload_a(13);
extern "C" const double* scalar_a() { return &replica_scalar; }
extern "C" const unsigned char* blob_a() { return replica_blob; }
extern "C" const ReplicaPayload* payload_a() { return &replica_payload; }
extern "C" int read_a() { return replica_payload.read() + unrelated_payload_a.read(); }

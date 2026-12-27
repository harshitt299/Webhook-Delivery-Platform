import mongoose from 'mongoose';

const endpointSchema = new mongoose.Schema(
  {
    owner: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'ApiKey',
      required: true,
      index: true,
    },
    url: {
      type: String,
      required: true,
      trim: true,
    },
    description: {
      type: String,
      default: '',
      maxlength: 500,
    },
    // Used by the RECEIVER to verify our HMAC signature (Phase 3).
    // Shown once at creation, then masked; rotatable.
    secret: {
      type: String,
      required: true,
    },
    disabled: {
      type: Boolean,
      default: false,
      index: true,
    },
    disabledReason: {
      type: String,
      default: null,
    },
    // Event-type subscription: "*" means all events.
    events: {
      type: [String],
      default: ['*'],
      validate: [(v) => v.length > 0, 'at least one event type required'],
    },
    // Proof that the URL passed the SSRF check at registration time.
    ssrfCheck: {
      ok: { type: Boolean, default: false },
      resolvedIp: { type: String, default: null },
      checkedAt: { type: Date, default: null },
    },
  },
  { timestamps: true }
);

// One endpoint may have many deliveries; uniqueness is enforced per (event, endpoint) later.
endpointSchema.index({ owner: 1, disabled: 1 });

export const Endpoint = mongoose.model('Endpoint', endpointSchema);

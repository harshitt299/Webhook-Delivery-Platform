import mongoose from 'mongoose';

const apiKeySchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: true,
      trim: true,
      maxlength: 100,
    },
    // sha256 of the raw key. Raw key is shown ONCE at creation and never stored.
    keyHash: {
      type: String,
      required: true,
      unique: true,
      index: true,
    },
    // e.g. "wk_live_ab12cd34" — safe to show in UI, helps identify a leaked key
    prefix: {
      type: String,
      required: true,
    },
    disabled: {
      type: Boolean,
      default: false,
      index: true,
    },
    lastUsedAt: {
      type: Date,
      default: null,
    },
  },
  { timestamps: true }
);

export const ApiKey = mongoose.model('ApiKey', apiKeySchema);

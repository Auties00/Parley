package com.github.auties00.parley.harness.model;

/// A difference between Parley and the model of one of its components.
public final class ModelMismatch extends AssertionError {
    /// Creates the failure.
    ///
    /// @param message what differed, where, and how to replay it
    ModelMismatch(String message) {
        super(message);
    }
}

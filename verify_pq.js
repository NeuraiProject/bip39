// Keep the original CLI entry point for the current Core-compatible address vector.
import('./test-derivation.mjs').catch(error => {
    console.error(error);
    process.exitCode = 1;
});

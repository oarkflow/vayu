# API Stability Policy
- Semver: MAJOR breaking, MINOR additive, PATCH fixes.
- Public API: exported identifiers in vayu, vayu/json, vayu/middlewares.
- Deprecation: marked Deprecated in godoc for >=1 minor before removal.
- Plugin ABI: PluginInfo.MinCoreVersion checked via CheckPluginCompat.
- Transport ABI: Transport interface is stable; new transports register
  via RegisterTransport without core changes.
- Config: config tree keys are stable within major; schema validation
  via ValidateConfigSchema.

-- Emit machine-readable JSON metrics line at the end of a wrk run.
done = function(summary, latency, requests)
   local rps = summary.requests / (summary.duration / 1000000.0)
   local err_total = summary.errors.connect + summary.errors.read +
                     summary.errors.write + summary.errors.status +
                     summary.errors.timeout
   io.write(string.format(
      "\nWRK_JSON:{\"requests\":%d,\"duration_us\":%d,\"rps\":%.2f," ..
      "\"bytes\":%d,\"p50_us\":%.2f,\"p90_us\":%.2f,\"p99_us\":%.2f," ..
      "\"p999_us\":%.2f,\"max_us\":%.2f,\"err_connect\":%d," ..
      "\"err_read\":%d,\"err_write\":%d,\"err_status\":%d," ..
      "\"err_timeout\":%d,\"err_total\":%d}\n",
      summary.requests,
      summary.duration,
      rps,
      summary.bytes,
      latency:percentile(50.0),
      latency:percentile(90.0),
      latency:percentile(99.0),
      latency:percentile(99.9),
      latency.max,
      summary.errors.connect,
      summary.errors.read,
      summary.errors.write,
      summary.errors.status,
      summary.errors.timeout,
      err_total
   ))
end

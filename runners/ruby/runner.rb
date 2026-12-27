# Runs Ruby JWT libraries over the test cases. Protocol: see runners/README.md.
# json-jwt goes first: loading it later would leave both gems sharing the JWT constant.
require "json"
require "json/jwt"
require "jwt"

job = JSON.parse($stdin.read)
secret, alg = job.values_at("secret", "alg")

parsers = [
  ["jwt", "ruby-jwt", "verify", ->(t) { JWT.decode(t, secret, true, algorithm: alg).first }],
  # json-jwt leaves exp and nbf to the application, so the harness skips it on time cases.
  ["json-jwt", "json-jwt", "verify", ->(t) { JSON::JWT.decode(t, secret, alg.to_sym).to_h }],
  ["jwt", "ruby-jwt", "decode", ->(t) { JWT.decode(t, nil, false).first }],
]

out = parsers.map do |gem_name, name, mode, parse|
  results = job["cases"].to_h do |c|
    result =
      begin
        { ok: true, claims: JSON.generate(parse.call(c["token"])) }
      rescue StandardError, SystemStackError => e
        { ok: false, error: "#{e.class}: #{e.message}".scrub("?")[0, 200] }
      end
    [c["id"], result]
  end
  { parser: name, mode: mode, lang: "ruby", version: Gem.loaded_specs[gem_name].version.to_s,
    checks_time: name != "json-jwt", results: results }
end
puts JSON.generate(out)

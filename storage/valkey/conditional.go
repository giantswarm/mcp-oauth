package valkey

import (
	"context"
	"errors"
	"strconv"
	"time"

	vk "github.com/valkey-io/valkey-go"
)

var compareAndSwapScript = vk.NewLuaScriptNoSha(`
local current = redis.call('GET', KEYS[1])
if current == ARGV[1] or (not current and ARGV[4] == 'true') then
    if tonumber(ARGV[3]) > 0 then
        redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
    else
        redis.call('SET', KEYS[1], ARGV[2])
    end
    return {1}
end
if current then
    return {0, current}
end
return {0}
`)

func (s *Store) compareAndSwap(ctx context.Context, key, expected, next string, ttl time.Duration, createIfAbsent bool) (string, bool, error) {
	var millis int64
	if ttl > 0 {
		millis = max(ttl.Milliseconds(), 1)
	}
	result, err := compareAndSwapScript.Exec(ctx, s.client, []string{key},
		[]string{expected, next, strconv.FormatInt(millis, 10), strconv.FormatBool(createIfAbsent)}).ToArray()
	if err != nil {
		return "", false, err
	}
	if len(result) == 0 {
		return "", false, errors.New("empty compare-and-swap result")
	}
	status, err := result[0].AsInt64()
	if err != nil {
		return "", false, err
	}
	if status == 1 {
		return next, true, nil
	}
	if len(result) < 2 {
		return "", false, nil
	}
	current, err := result[1].ToString()
	return current, false, err
}

// compareAndDeleteScript checks the expected value and deletes in one operation.
var compareAndDeleteScript = vk.NewLuaScriptNoSha(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
`)

func (s *Store) compareAndDelete(ctx context.Context, key, expected string) (bool, error) {
	deleted, err := compareAndDeleteScript.Exec(ctx, s.client, []string{key}, []string{expected}).AsInt64()
	return deleted == 1, err
}

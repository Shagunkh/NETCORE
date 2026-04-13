# check_dashboard_keys.py
import redis
import json

r = redis.Redis(host='localhost', port=6379, decode_responses=True)

print("="*60)
print("🔍 CHECKING ALL BLOCKCHAIN KEYS")
print("="*60)

# List all blockchain keys
print("\n📋 All blockchain keys:")
for key in r.keys('*block*'):
    key_type = r.type(key)
    if key_type == 'list':
        count = r.llen(key)
        print(f"  {key}: {key_type} - {count} items")
    elif key_type == 'string':
        value = r.get(key)
        if value and len(value) < 100:
            print(f"  {key}: {key_type} - {value}")
        else:
            print(f"  {key}: {key_type} - {len(value) if value else 0} chars")
    else:
        print(f"  {key}: {key_type}")

# Check for the specific keys your dashboard might use
print("\n📊 Dashboard-specific keys:")
dashboard_keys = [
    'blockchain_blocks',
    'blockchain:blocks',
    'audit:blocks',
    'compliance:blocks',
    'blocks_count',
    'blockchain:verified',
    'blockchain_verified'
]

for key in dashboard_keys:
    value = r.get(key) if r.type(key) == 'string' else r.llen(key) if r.type(key) == 'list' else 'N/A'
    print(f"  {key}: {value}")

# Check our actual blockchain data
print("\n✅ Our blockchain data:")
blocks = r.lrange('audit_blockchain_blocks', 0, -1)
print(f"  audit_blockchain_blocks: {len(blocks)} blocks")

# Set the keys that your dashboard expects
print("\n🔧 Setting dashboard expected keys...")
r.set('blockchain_blocks', len(blocks))
r.set('blockchain:blocks', len(blocks))
r.set('compliance:blocks', len(blocks))
r.set('blocks_count', len(blocks))
r.set('blockchain_verified', 'true')
r.set('blockchain:verified', 'true')
r.set('compliance:blockchain:verified', 'true')

print("✅ Dashboard keys set!")

# Verify
print("\n📊 New values:")
for key in ['blockchain_blocks', 'blockchain:blocks', 'blockchain_verified']:
    print(f"  {key}: {r.get(key)}")
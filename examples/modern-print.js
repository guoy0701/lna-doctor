// 页面已上 https，按官方指南写法
export async function printLabel(data) {
  const r = await fetch('http://127.0.0.1:5000/print', {
    method: 'POST',
    body: JSON.stringify(data),
    targetAddressSpace: 'loopback',
  });
  return r.ok;
}
export function openScale() {
  return new WebSocket('ws://127.0.0.1:9001');
}
export async function canUseLocal() {
  try {
    const s = await navigator.permissions.query({ name: 'loopback-network' });
    return s.state;
  } catch (e) {
    return 'unknown';
  }
}

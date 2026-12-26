import { useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { API_BASE, getAuthHeaders } from './api';

export interface LiveStreamEvent {
  id: string;
  type: string;
  timestamp: string;
  data: any;
}

export function useEventStream() {
  const queryClient = useQueryClient();
  const [isConnected, setIsConnected] = useState(false);
  const [lastEvent, setLastEvent] = useState<LiveStreamEvent | null>(null);
  const [recentEvents, setRecentEvents] = useState<LiveStreamEvent[]>([]);

  useEffect(() => {
    const controller = new AbortController();
    let retry: number | undefined;
    const dispatch = (type: string, payload: string) => {
      if (type === 'connected') return;
      let data;
      try { data = JSON.parse(payload); } catch { return; }
      if (!data || typeof data !== 'object') return;
      const event = { id: crypto.randomUUID(), type, timestamp: new Date().toISOString(), data };
      setLastEvent(event);
      setRecentEvents(previous => [event, ...previous.slice(0, 19)]);
      queryClient.invalidateQueries({ queryKey: ['incidents'] });
      if (data.incident_id) {
        for (const key of ['incident', 'timeline', 'chain-verification', 'hash-chain', 'findings', 'response-actions']) {
          queryClient.invalidateQueries({ queryKey: [key, data.incident_id] });
        }
      }
      if (type.startsWith('approval_')) queryClient.invalidateQueries({ queryKey: ['pending-approvals'] });
    };

    async function connect() {
      if (!sessionStorage.getItem('packetpatrol_token') || controller.signal.aborted) return;
      try {
        const response = await fetch(`${API_BASE}/stream/events`, {
          headers: { ...getAuthHeaders(), Accept: 'text/event-stream' },
          signal: controller.signal,
          cache: 'no-store',
        });
        if (response.status === 401 || response.status === 403) {
          setIsConnected(false);
          if (response.status === 401) {
            sessionStorage.removeItem('packetpatrol_token');
            sessionStorage.removeItem('packetpatrol_user');
            queryClient.clear();
            window.location.replace('/login?expired=true');
          }
          return;
        }
        if (!response.ok || !response.body) throw new Error('Stream unavailable');
        setIsConnected(true);
        const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
        let buffer = '';
        while (!controller.signal.aborted) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer = (buffer + value).replace(/\r\n/g, '\n');
          const frames = buffer.split('\n\n');
          buffer = frames.pop() ?? '';
          for (const frame of frames) {
            const lines = frame.split('\n');
            const type = lines.find(line => line.startsWith('event:'))?.slice(6).trim();
            const data = lines.filter(line => line.startsWith('data:')).map(line => line.slice(5).trimStart());
            if (type && data.length && !controller.signal.aborted) dispatch(type, data.join('\n'));
          }
        }
      } catch {
        // Reconnect after transient network failures.
      }
      if (!controller.signal.aborted) {
        setIsConnected(false);
        retry = window.setTimeout(connect, 4000);
      }
    }
    void connect();
    return () => {
      controller.abort();
      window.clearTimeout(retry);
    };
  }, [queryClient]);

  return { isConnected, lastEvent, recentEvents };
}

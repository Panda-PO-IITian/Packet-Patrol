import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { BookOpen, Search, Sparkles, Database, FileText, CheckCircle2 } from 'lucide-react';
import { fetchKnowledge } from '../lib/api';

export const KnowledgeView: React.FC = () => {
  const [searchTerm, setSearchTerm] = useState('credential stuffing');

  const { data: results, isLoading, refetch, isFetching } = useQuery({
    queryKey: ['knowledge', searchTerm],
    queryFn: () => fetchKnowledge(searchTerm),
  });

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    if (searchTerm.trim()) {
      refetch();
    }
  };

  const sampleQueries = [
    'credential stuffing',
    'NIST SP 800-61',
    'lateral movement',
    'ransomware containment',
    'GDPR notification',
    'Kerberos Golden Ticket',
  ];

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* 1. Header Banner */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-6 shadow-xs">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-blue-50 border border-blue-200 text-blue-700 text-xs font-mono font-bold tracking-wide mb-2 shadow-2xs">
              <span className="w-2 h-2 rounded-full bg-blue-600 animate-pulse"></span>
              <span>OFFLINE VECTOR SEARCH</span>
              <span className="text-slate-300">|</span>
              <span>pgvector / SQLite Index</span>
            </div>
            <h1 className="text-2xl font-bold text-slate-900 tracking-tight flex items-center gap-2.5">
              <BookOpen className="w-6 h-6 text-blue-600" />
              <span>Cybersecurity Knowledge Base</span>
            </h1>
            <p className="text-xs text-slate-500 font-sans mt-1 max-w-3xl leading-relaxed">
              Local 384-dimensional vector search over NIST SP 800-61, MITRE ATT&amp;CK Enterprise, CISA advisories, and incident response playbooks.
            </p>
          </div>

          <div className="text-xs font-mono text-slate-600 bg-slate-50 border border-slate-200 px-3 py-2 rounded-xl flex items-center space-x-2 shrink-0">
            <Database className="w-4 h-4 text-blue-600" />
            <span>OFFLINE SEARCH · 384 DIMENSIONS</span>
          </div>
        </div>
      </div>

      {/* 2. Search Bar & Query Chips */}
      <div className="bg-white border border-slate-200/80 rounded-2xl p-6 shadow-xs space-y-4">
        <form onSubmit={handleSearch} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search cybersecurity frameworks, playbooks, procedures, tactics..."
              className="w-full bg-slate-50 border border-slate-200 rounded-xl pl-10 pr-4 py-2 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 font-sans"
            />
          </div>
          <button
            type="submit"
            disabled={isFetching}
            className="px-5 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold flex items-center justify-center space-x-2 shadow-xs transition-all active:scale-95 disabled:opacity-50 shrink-0"
          >
            <Sparkles className="w-4 h-4" />
            <span>{isFetching ? 'Searching...' : 'Semantic Search'}</span>
          </button>
        </form>

        {/* Suggested Queries */}
        <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
          <span className="text-slate-600 font-mono text-[11px] uppercase tracking-wide">
            Suggested Queries:
          </span>
          {sampleQueries.map((q) => (
            <button
              key={q}
              onClick={() => {
                setSearchTerm(q);
              }}
              className={`px-2.5 py-1 rounded-lg text-xs font-mono transition-colors border ${
                searchTerm === q
                  ? 'bg-blue-50 text-blue-700 border-blue-200 font-bold'
                  : 'bg-slate-50 hover:bg-slate-100 text-slate-600 border-slate-200'
              }`}
            >
              {q}
            </button>
          ))}
        </div>
      </div>

      {/* 3. Retrieval Results */}
      <div className="space-y-4">
        <div className="flex items-center justify-between text-xs font-mono text-slate-600 px-1">
          <span className="font-bold">
            RETRIEVED KNOWLEDGE CHUNKS ({results?.length || 0})
          </span>
          <span className="flex items-center space-x-1.5 text-emerald-700 font-semibold">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />
            <span>STRICT GROUNDING · SOURCE VERIFIED</span>
          </span>
        </div>

        {isLoading ? (
          <div className="p-12 bg-white rounded-2xl border border-slate-200 text-center text-xs text-slate-400 font-mono space-y-2">
            <div className="w-6 h-6 border-2 border-blue-600 border-t-transparent rounded-full animate-spin mx-auto"></div>
            <div>RETRIEVING DENSE VECTOR CHUNKS FROM KNOWLEDGE STORE...</div>
          </div>
        ) : !results || results.length === 0 ? (
          <div className="p-12 bg-white rounded-2xl border border-slate-200 text-center space-y-3">
            <BookOpen className="w-8 h-8 text-slate-300 mx-auto" />
            <div className="text-sm font-bold text-slate-700">No Matching Knowledge Chunks Found</div>
            <p className="text-xs text-slate-500 max-w-md mx-auto">
              Try searching for specific technical terms like <code className="font-mono text-blue-600">credential compromise</code>, <code className="font-mono text-blue-600">NIST SP 800-61</code>, or <code className="font-mono text-blue-600">ransomware</code>.
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4">
            {results.map((k) => (
              <div
                key={k.id}
                className="p-6 bg-white border border-slate-200/80 rounded-2xl shadow-xs space-y-4 hover:border-blue-300 hover:shadow-md transition-all"
              >
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-100">
                  <div className="font-bold text-slate-900 text-sm flex items-center space-x-2">
                    <FileText className="w-4 h-4 text-blue-600 shrink-0" />
                    <span>{k.title}</span>
                  </div>
                  <div className="flex items-center space-x-2 text-[10px] font-mono">
                    <span className="px-2.5 py-0.5 rounded-full bg-indigo-50 text-indigo-700 border border-indigo-200 font-bold">
                      FRAMEWORK: {k.framework}
                    </span>
                    {k.score !== undefined && (
                      <span className="px-2.5 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 font-bold">
                        SIMILARITY: {(k.score * 100).toFixed(1)}%
                      </span>
                    )}
                  </div>
                </div>

                <div className="bg-slate-50 p-4 rounded-xl border border-slate-200/60">
                  <p className="text-xs text-slate-700 leading-relaxed font-sans whitespace-pre-wrap">
                    {k.content}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-[11px] font-mono text-slate-600 pt-2 border-t border-slate-100">
                  {k.source_id && <span>SOURCE: <strong className="text-slate-800">{k.source_id}</strong></span>}
                  {k.document_id && <span>DOC: <strong className="text-slate-800">{k.document_id}</strong></span>}
                  {k.chunk_id && <span>CHUNK: <strong className="text-slate-800">{k.chunk_id}</strong></span>}
                  {k.section && <span>SECTION: <strong className="text-slate-800">{k.section}</strong></span>}
                  {k.version && <span>VERSION: <strong className="text-slate-800">{k.version}</strong></span>}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
export default KnowledgeView;

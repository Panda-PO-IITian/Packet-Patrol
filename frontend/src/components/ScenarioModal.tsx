import React, { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Layers,
  X,
  Play,
  Search,
  AlertTriangle,
  Shield,
  Key,
  Mail,
  Cloud,
  FileCode,
  HardDrive,
  Database,
  ArrowRightLeft,
  WifiOff,
  UserCheck,
  CheckCircle2
} from 'lucide-react';
import { fetchScenarios } from '../lib/api';
import { ScenarioMetadata } from '../types';


interface ScenarioModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const ScenarioModal: React.FC<ScenarioModalProps> = ({ isOpen, onClose }) => {
  const navigate = useNavigate();
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');


  const { data: scenariosData, isLoading, isError } = useQuery({
    queryKey: ['scenarios'],
    queryFn: fetchScenarios,
    enabled: isOpen,
  });

  const scenarios: ScenarioMetadata[] = useMemo(() => scenariosData || [], [scenariosData]);

  const categories = useMemo(() => {
    const set = new Set<string>();
    scenarios.forEach((s) => {
      if (s.category) set.add(s.category);
    });
    return ['ALL', ...Array.from(set)];
  }, [scenarios]);

  const filteredScenarios = useMemo(() => {
    return scenarios.filter((s) => {
      const matchCat = selectedCategory === 'ALL' || s.category === selectedCategory;
      const matchSearch =
        !searchQuery.trim() ||
        s.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
        s.description.toLowerCase().includes(searchQuery.toLowerCase()) ||
        s.threat_vector.toLowerCase().includes(searchQuery.toLowerCase()) ||
        s.mitre_techniques.some((t) => t.toLowerCase().includes(searchQuery.toLowerCase()));
      return matchCat && matchSearch;
    });
  }, [scenarios, selectedCategory, searchQuery]);

  const handleOpenSimulation = (scenarioKey: string) => {
    onClose();
    navigate(`/scenarios/${scenarioKey}`);
  };


  if (!isOpen) return null;

  const getCategoryIcon = (category: string) => {
    switch (category) {
      case 'CREDENTIAL':
        return <Key className="w-3.5 h-3.5" />;
      case 'EMAIL':
        return <Mail className="w-3.5 h-3.5" />;
      case 'CLOUD':
        return <Cloud className="w-3.5 h-3.5" />;
      case 'APP':
        return <FileCode className="w-3.5 h-3.5" />;
      case 'MALWARE':
        return <HardDrive className="w-3.5 h-3.5" />;
      case 'DATABASE':
        return <Database className="w-3.5 h-3.5" />;
      case 'NETWORK':
        return <ArrowRightLeft className="w-3.5 h-3.5" />;
      case 'AVAILABILITY':
        return <WifiOff className="w-3.5 h-3.5" />;
      case 'INSIDER':
        return <UserCheck className="w-3.5 h-3.5" />;
      default:
        return <Layers className="w-3.5 h-3.5" />;
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs">
      <div className="bg-white border border-slate-200 rounded-2xl max-w-5xl w-full max-h-[90vh] flex flex-col shadow-2xl overflow-hidden text-slate-900">
        {/* Header */}
        <div className="p-5 border-b border-slate-100 flex items-center justify-between shrink-0">
          <div className="flex items-center space-x-3">
            <div className="p-2.5 bg-blue-50 border border-blue-200 rounded-xl text-blue-700">
              <Layers className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <h2 className="text-base font-bold text-slate-900 tracking-tight">
                  SCENARIO CENTER
                </h2>
                <span className="px-2.5 py-0.5 text-[10px] font-mono font-bold bg-blue-50 text-blue-700 border border-blue-200 rounded-full">
                  {scenarios.length > 0 ? `${scenarios.length} SIMULATION TEMPLATES` : '19 SIMULATION TEMPLATES'}
                </span>
              </div>
              <p className="text-xs text-slate-500 mt-0.5">
                Interactive incident-response simulations. Opening a scenario does not create a live incident.
              </p>

            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-slate-700 rounded-xl hover:bg-slate-100 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Filter & Search Bar */}
        <div className="px-5 py-3 border-b border-slate-100 bg-slate-50/60 flex flex-col sm:flex-row gap-3 items-center justify-between shrink-0">
          {/* Categories */}
          <div className="flex items-center space-x-1.5 overflow-x-auto w-full sm:w-auto pb-1 sm:pb-0 scrollbar-none">
            {categories.map((cat) => (
              <button
                key={cat}
                onClick={() => setSelectedCategory(cat)}
                className={`px-3 py-1 rounded-lg text-xs font-semibold whitespace-nowrap transition-colors border ${
                  selectedCategory === cat
                    ? 'bg-blue-600 text-white border-blue-600 shadow-2xs'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100 border-slate-200/80 bg-white'
                }`}
              >
                {cat === 'ALL' ? 'All Scenarios' : cat}
              </button>
            ))}
          </div>

          {/* Search Input */}
          <div className="relative w-full sm:w-64 shrink-0">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search techniques, title..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-9 pr-3 py-1.5 bg-white border border-slate-200 rounded-xl text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500 font-sans"
            />
          </div>
        </div>

        {/* Scenarios Grid / List */}
        <div className="p-5 overflow-y-auto space-y-4 flex-1">
          {isLoading ? (
            <div className="p-12 text-center text-xs font-mono text-slate-400">
              Loading simulation catalog...
            </div>
          ) : isError ? (
            <div className="p-12 text-center text-xs text-rose-600">
              Failed to load simulation catalog. Please ensure backend is running.
            </div>
          ) : filteredScenarios.length === 0 ? (
            <div className="p-12 text-center text-xs text-slate-500">
              No simulation scenarios match your filter criteria.
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4">
              {filteredScenarios.map((scenario) => {
                const scenarioKey = scenario.scenario_key || scenario.id;


                return (
                  <div
                    key={scenario.id}
                    className="bg-white border border-slate-200/80 hover:border-blue-300 rounded-xl p-5 transition-all hover:shadow-sm flex flex-col justify-between space-y-3"
                  >
                    <div>
                      {/* Top Badges */}
                      <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                        <div className="flex items-center space-x-2">
                          <span className="inline-flex items-center space-x-1 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-slate-100 border border-slate-200 text-slate-700">
                            {getCategoryIcon(scenario.category)}
                            <span>{scenario.category}</span>
                          </span>

                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold border font-mono ${
                              scenario.severity === 'CRITICAL'
                                ? 'bg-rose-100 text-rose-800 border-rose-200'
                                : 'bg-orange-100 text-orange-800 border-orange-200'
                            }`}
                          >
                            {scenario.severity}
                          </span>

                          <span className="text-[10px] font-mono text-slate-500">
                            {scenario.incident_type}
                          </span>
                        </div>

                        {/* GDPR indicator */}
                        {scenario.triggers_gdpr ? (
                          <div className="inline-flex items-center space-x-1 px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-amber-50 text-amber-800 border border-amber-200">
                            <AlertTriangle className="w-3 h-3 text-amber-600" />
                            <span>GDPR 72h CLOCK TRIGGERED</span>
                          </div>
                        ) : (
                          <div className="inline-flex items-center space-x-1 px-2 py-0.5 rounded text-[10px] font-mono text-slate-500 bg-slate-50 border border-slate-200">
                            <Shield className="w-3 h-3 text-slate-400" />
                            <span>INTERNAL NON-PII</span>
                          </div>
                        )}
                      </div>

                      {/* Title & Description */}
                      <h3 className="text-base font-bold text-slate-900 group-hover:text-blue-600 transition-colors">
                        {scenario.title}
                      </h3>
                      <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                        {scenario.description}
                      </p>

                      {/* Threat Vector Callout */}
                      <div className="mt-3 p-3 bg-slate-50 rounded-xl border border-slate-200/60 text-xs">
                        <div className="font-mono text-[10px] text-blue-700 font-bold mb-0.5 uppercase">
                          THREAT VECTOR &amp; AUDIT FINDING:
                        </div>
                        <div className="text-slate-700 text-[11px] leading-relaxed">
                          {scenario.threat_vector}
                        </div>
                      </div>

                      {/* MITRE Techniques */}
                      <div className="mt-3 flex flex-wrap items-center gap-1.5">
                        <span className="text-[10px] font-mono text-slate-500 mr-1 uppercase">
                          MITRE ATT&amp;CK:
                        </span>
                        {scenario.mitre_techniques.map((tech) => (
                          <span
                            key={tech}
                            className="px-2 py-0.5 bg-indigo-50 border border-indigo-200 rounded text-[10px] font-mono text-indigo-700 font-semibold"
                          >
                            {tech}
                          </span>
                        ))}
                      </div>
                    </div>

                    {/* Bottom Action Bar */}
                    <div className="pt-3 border-t border-slate-100 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="text-[11px] text-slate-500 font-mono">
                        <span className="text-emerald-700 font-bold">RECOMMENDED:</span>{' '}
                        {scenario.recommended_action}
                      </div>

                      <button
                        onClick={() => handleOpenSimulation(scenarioKey)}
                        className="sm:shrink-0 px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold shadow-xs transition-all flex items-center justify-center space-x-1.5 active:scale-95 cursor-pointer"
                      >
                        <Play className="w-3.5 h-3.5 fill-current" />
                        <span>OPEN SIMULATION</span>
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="p-4 border-t border-slate-100 bg-slate-50/60 flex items-center justify-between text-xs text-slate-500">
          <div className="flex items-center space-x-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-600" />
            <span className="font-mono text-[11px]">Stateless in-memory simulation templates • Zero production incident pollution</span>
          </div>
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-xl text-xs font-semibold transition-colors border border-slate-200/60 cursor-pointer"
          >
            Close
          </button>
        </div>

      </div>
    </div>
  );
};
export default ScenarioModal;

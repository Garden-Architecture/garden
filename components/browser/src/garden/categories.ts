/** Local, deterministic subject hints from information already acquired. These
 * are not Product classifications and never create Ledger changes. */
const subjects: Array<{ name: string; color: string; terms: RegExp }> = [
  {name: "Context", color: "#6F8FB8", terms: /context|working set|working representation|interest/i},
  {name: "Recovery", color: "#D98B3A", terms: /recover|interrupt|retain safe|continuity|retry|offline|restart/i},
  {name: "Runtime", color: "#8C6FC8", terms: /runtime|provisional|semantic mapping|derived view/i},
  {name: "Authority", color: "#C96E5A", terms: /authority|authoris|authorization|permission|gate|disclosure/i},
  {name: "Governance", color: "#C9A23A", terms: /govern|decision|approval|consequential/i},
  {name: "Interoperability", color: "#5E748E", terms: /interoperab|independent|existing systems|connection|cross.ledger/i},
  {name: "Performance", color: "#B8B09B", terms: /perform|scalab|efficien|resource use/i},
  {name: "Product knowledge", color: "#B97A8C", terms: /product|goal|work item|domain knowledge/i},
  {name: "Browser UI", color: "#9A8FB8", terms: /browser|interface|explorer|studio/i},
];
export function categoryFor(text: string, fallback?: {name:string;color:string}) {
  return subjects.find(subject => subject.terms.test(text)) ?? fallback ?? {name:"Unclassified",color:"#8E877E"};
}

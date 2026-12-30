// Command order asks Porcupine whether what many clients of the API were told at the same time can
// be explained by one order of all their requests (linearizability).
//
// Porcupine (github.com/anishathalye/porcupine), which others wrote, looks for that order. Ours is
// only the rule of a ledger, step() below: a list to which entries come at the end and in which
// nothing ever changes. Each request has its effect, or sees the list, at one moment between the
// call and the answer.
//
// Standard input is one JSON object:
//
//	{"start": 12, "chain": ["…", …], "operations": [{"client": 3, "call": 170, "return": 290,
//	 "kind": "add", "first": 13, "count": 2, "hashes": ["", "…"]}, …]}
//
// start is how many entries there were before the first request, chain the hash of every entry at
// the end. The kinds of an operation, and what its answer said:
//
//	add    the entries from number `first` on, `count` of them, were added (a hash that the
//	       answer did not tell is empty)
//	again  the same, but in answer to a request that was repeated later: they are there already
//	head   there are `count` entries, and the last one has this hash
//	read   from number `first` on there are these entries, of at most `count` asked for; `more`
//	       says whether others follow
//
// The exit code is 0 if there is such an order and 1 if there is none; then it prints the requests
// that the longest order it found has no place for. 2 is any other failure.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/anishathalye/porcupine"
)

type operation struct {
	Client int      `json:"client"`
	Call   int64    `json:"call"`
	Return int64    `json:"return"`
	Kind   string   `json:"kind"`
	First  int      `json:"first"`
	Count  int      `json:"count"`
	Hashes []string `json:"hashes"`
	More   *bool    `json:"more"`
}

type history struct {
	Start      int         `json:"start"`
	Chain      []string    `json:"chain"`
	Operations []operation `json:"operations"`
}

// holds says whether the entries from number `first` on have these hashes.
func holds(chain []string, first int, hashes []string) bool {
	if first < 1 || first-1+len(hashes) > len(chain) {
		return false
	}
	for i, hash := range hashes {
		if hash != "" && hash != chain[first-1+i] {
			return false
		}
	}
	return true
}

// step is the rule: may a ledger with `there` entries give this answer, and how many has it then?
func step(chain []string, there int, op operation) (bool, int) {
	last := op.First - 1 + op.Count
	switch op.Kind {
	case "add":
		return op.First == there+1 && len(op.Hashes) == op.Count && holds(chain, op.First, op.Hashes), last
	case "again":
		return last <= there && len(op.Hashes) == op.Count && holds(chain, op.First, op.Hashes), there
	case "head":
		return op.Count == there && len(op.Hashes) == 1 && holds(chain, op.Count, op.Hashes), there
	case "read":
		all := max(0, min(op.Count, there-op.First+1))
		return len(op.Hashes) == all && holds(chain, op.First, op.Hashes) && (op.More == nil || *op.More == (last < there)), there
	}
	return false, there
}

func main() {
	var told history
	if err := json.NewDecoder(os.Stdin).Decode(&told); err != nil {
		fmt.Fprintln(os.Stderr, "order:", err)
		os.Exit(2)
	}
	operations := make([]porcupine.Operation, len(told.Operations))
	for i, op := range told.Operations {
		operations[i] = porcupine.Operation{ClientId: op.Client, Input: i, Call: op.Call, Return: op.Return}
	}
	model := porcupine.Model{
		Init: func() any { return told.Start },
		Step: func(state, input, _ any) (bool, any) {
			ok, there := step(told.Chain, state.(int), told.Operations[input.(int)])
			return ok, there
		},
	}
	switch porcupine.CheckOperationsTimeout(model, operations, time.Minute) {
	case porcupine.Ok:
		fmt.Printf("one order explains all %d answers\n", len(operations))
	case porcupine.Illegal:
		fmt.Printf("no order explains all %d answers\n", len(operations))
		_, info := porcupine.CheckOperationsVerbose(model, operations, 10*time.Second)
		explained := map[int]bool{}
		for _, orders := range info.PartialLinearizationsOperations() {
			longest := []porcupine.Operation{}
			for _, order := range orders {
				if len(order) > len(longest) {
					longest = order
				}
			}
			for _, op := range longest {
				explained[op.Input.(int)] = true
			}
		}
		left := 0
		for i, op := range told.Operations {
			if !explained[i] && left < 10 {
				left++
				line, _ := json.Marshal(op)
				fmt.Printf("  no place for request %d: %s\n", i, line)
			}
		}
		os.Exit(1)
	default:
		fmt.Fprintln(os.Stderr, "order: not decided within a minute")
		os.Exit(2)
	}
}

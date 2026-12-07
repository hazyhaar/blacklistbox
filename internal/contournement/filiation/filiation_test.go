package filiation

// Données synthétiques ; emitter: generator ; générateur : filiation_test.go.
import (
	"testing"
	"time"

	"github.com/hazyhaar/blacklistbox/internal/contournement/contrat"
)

func nouvelle(t *testing.T) contrat.Filiation {
	t.Helper()
	fabrique, ok := any(Fabrique{}).(contrat.FabriqueFiliation)
	if !ok {
		t.Fatal("Fabrique ne réalise pas contrat.FabriqueFiliation : Nouvelle manque")
	}
	f := fabrique.Nouvelle()
	if f == nil {
		t.Fatal("Nouvelle rend nil")
	}
	if n := f.Taille(); n != 0 {
		t.Fatalf("Nouvelle : Taille = %d, attendu 0", n)
	}
	return f
}

func porteur(t *testing.T, f contrat.Filiation, pid contrat.Pid, attendu contrat.Processus) {
	t.Helper()
	var obtenu contrat.Processus
	if ok := f.Porteur(pid, &obtenu); !ok || obtenu != attendu {
		t.Fatalf("Porteur(%d) = (%+v, %t), attendu (%+v, true)", pid, obtenu, ok, attendu)
	}
}

func chaine(t *testing.T) (contrat.Filiation, contrat.Processus) {
	t.Helper()
	f := nouvelle(t)
	a := contrat.Processus{Pid: 100, Ppid: 1, Exe: "/bin/a", Appel: "x", AppelParent: "amont", Projet: "projet", Noeud: "noeud"}
	f.Executer(&a)
	f.Naitre(101, a.Pid)
	f.Naitre(102, 101)
	return f, a
}

func TestFiliationCas1Ascendance(t *testing.T) {
	t.Parallel()
	f, a := chaine(t)
	porteur(t, f, 102, a)
}

func TestFiliationCas2PorteurPropre(t *testing.T) {
	t.Parallel()
	f, _ := chaine(t)
	c := contrat.Processus{Pid: 102, Ppid: 101, Exe: "/bin/c", Appel: "y", AppelParent: "x", Projet: "autre", Noeud: "enfant"}
	attendu := c
	f.Executer(&c)
	c = contrat.Processus{} // Executer doit conserver une copie, pas l'adresse.
	porteur(t, f, 102, attendu)
}

func TestFiliationCas3MortEtReadoption(t *testing.T) {
	t.Parallel()
	f, a := chaine(t)
	if n := f.Taille(); n != 3 {
		t.Fatalf("avant mort : Taille = %d, attendu 3", n)
	}
	f.Mourir(101)
	t.Run("cas3", func(t *testing.T) {
		porteur(t, f, 102, a)
		if n := f.Taille(); n != 2 {
			t.Errorf("après mort : Taille = %d, attendu 2", n)
		}
		var disparu contrat.Processus
		if f.Connu(101) || f.Copier(101, &disparu) {
			t.Error("le parent mort reste connu")
		}
	})
	t.Run("cas3b", func(t *testing.T) {
		c := contrat.Processus{Pid: 102, Ppid: 1, Exe: "/bin/readopte"}
		f.Executer(&c)
		porteur(t, f, 102, a)
		f.Mourir(a.Pid)
		porteur(t, f, 102, a)
	})
}

func TestFiliationCas3cSansAppel(t *testing.T) {
	t.Parallel()
	f := nouvelle(t)
	q := contrat.Processus{Pid: 200, Ppid: 1, Exe: "/bin/q"}
	f.Executer(&q)
	f.Naitre(201, q.Pid)
	f.Naitre(202, 201)
	f.Mourir(201)
	var obtenu contrat.Processus
	if f.Porteur(202, &obtenu) {
		t.Fatal("une chaîne sans Appel produit un porteur")
	}
	// Le témoin diffère seulement par la présence d'un Appel à la racine.
	g := nouvelle(t)
	q.Appel = "x"
	g.Executer(&q)
	g.Naitre(201, q.Pid)
	g.Naitre(202, 201)
	g.Mourir(201)
	porteur(t, g, 202, q)
}

func TestFiliationCas3dExecAvantMort(t *testing.T) {
	t.Parallel()
	f, a := chaine(t)
	c := contrat.Processus{Pid: 102, Ppid: 1, Exe: "/bin/c"}
	f.Executer(&c)
	f.Mourir(101)
	porteur(t, f, 102, a)
	attendu := c
	attendu.Ppid = 101
	var obtenu contrat.Processus
	if ok := f.Copier(102, &obtenu); !ok || obtenu != attendu {
		t.Fatalf("Copier(C) = (%+v, %t), attendu (%+v, true)", obtenu, ok, attendu)
	}
}

func TestFiliationCas3eImageHeritee(t *testing.T) {
	t.Parallel()
	f := nouvelle(t)
	a := contrat.Processus{Pid: 300, Ppid: 1, Exe: "/bin/a"}
	f.Executer(&a)
	f.Naitre(301, a.Pid)
	attendu := contrat.Processus{Pid: 301, Ppid: a.Pid, Exe: a.Exe}
	var obtenu contrat.Processus
	if ok := f.Copier(301, &obtenu); !ok || obtenu != attendu {
		t.Fatalf("Copier(B) = (%+v, %t), attendu (%+v, true)", obtenu, ok, attendu)
	}
	if f.Copier(302, &obtenu) {
		t.Fatal("Copier accepte un pid inconnu")
	}
	if f.Porteur(302, &obtenu) {
		t.Fatal("Porteur accepte un pid inconnu")
	}
}

func TestFiliationCas4Boucle(t *testing.T) {
	t.Parallel()
	f := nouvelle(t)
	a := contrat.Processus{Pid: 400, Ppid: 401, Exe: "/bin/a"}
	b := contrat.Processus{Pid: 401, Ppid: 400, Exe: "/bin/b"}
	racine := contrat.Processus{Pid: 402, Ppid: 1, Exe: "/bin/racine", Appel: "x"}
	f.Executer(&racine)
	f.Executer(&a)
	f.Executer(&b)
	type resultat struct {
		ok    bool
		duree time.Duration
	}
	fin := make(chan resultat, 1)
	go func() {
		var obtenu contrat.Processus
		debut := time.Now()
		ok := f.Porteur(a.Pid, &obtenu)
		fin <- resultat{ok, time.Since(debut)}
	}()
	limite := time.NewTimer(time.Second)
	defer limite.Stop()
	select {
	case r := <-fin:
		if r.ok {
			t.Error("une boucle sans Appel produit un porteur")
		}
		if r.duree >= time.Millisecond {
			t.Errorf("Porteur sur boucle : %s, attendu moins de 1 ms", r.duree)
		}
	case <-limite.C:
		t.Fatal("Porteur ne termine pas sur la boucle")
	}
	// Même graphe, avec seulement l'arête cyclique dirigée vers la racine.
	g := nouvelle(t)
	b.Ppid = racine.Pid
	g.Executer(&racine)
	g.Executer(&a)
	g.Executer(&b)
	porteur(t, g, a.Pid, racine)
}

func profondeur(t *testing.T, pas int) (contrat.Filiation, contrat.Processus, contrat.Pid) {
	t.Helper()
	f := nouvelle(t)
	a := contrat.Processus{Pid: 500, Ppid: 1, Exe: "/bin/racine", Appel: "x"}
	f.Executer(&a)
	pid := a.Pid
	for i := 0; i < pas; i++ {
		f.Naitre(pid+1, pid)
		pid++
	}
	return f, a, pid
}

func TestFiliationCas5Profondeur(t *testing.T) {
	t.Parallel()
	f, a, pid := profondeur(t, contrat.ProfondeurMax)
	porteur(t, f, pid, a)
	f.Naitre(pid+1, pid)
	var obtenu contrat.Processus
	if f.Porteur(pid+1, &obtenu) {
		t.Fatal("Porteur dépasse ProfondeurMax pas de Ppid")
	}
}

func TestFiliationPorteurSansAllocation(t *testing.T) {
	// Aucun t.Parallel : AllocsPerRun doit rester seul, y compris sous -race.
	f, a, pid := profondeur(t, 10)
	porteur(t, f, pid, a) // Échauffement et témoin fonctionnel avant la mesure.
	var obtenu contrat.Processus
	correct := true
	allocations := testing.AllocsPerRun(1000, func() {
		if !f.Porteur(pid, &obtenu) || obtenu != a {
			correct = false
		}
	})
	if !correct {
		t.Fatal("Porteur ne conserve pas le résultat exact pendant la mesure")
	}
	if allocations != 0 {
		t.Fatalf("Porteur, 10 pas stabilisés : %g allocs/op, attendu 0", allocations)
	}
}

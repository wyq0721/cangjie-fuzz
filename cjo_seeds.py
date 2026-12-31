"""Library packages for the cjo suite: (library source, program that uses every public declaration of it)."""

SEEDS = {
    "class": ("""package demo
public interface Shape { func area(): Int64; prop name: String }
public abstract class Base <: Shape {
    protected var w: Int64
    public let id: Int64
    public init(id: Int64, w!: Int64 = 3) { this.id = id; this.w = w }
    public open func area(): Int64 { w * w }
    public static func make(): Base { Sub(1) }
}
public open class Sub <: Base & ToString {
    public init(x: Int64) { super(x, w: x + 1) }
    public open override func area(): Int64 { super.area() + 1 }
    public prop name: String { get() { "sub" } }
    public mut prop size: Int64 { get() { w } set(v) { w = v } }
    public func toString(): String { "Sub" }
}
""", """import demo.*
class Mine <: Sub { init() { super(4) }; public override func area(): Int64 { size + id } }
main(): Int64 { let b: Base = Base.make(); let s = Sub(2); s.size = 5; let m: Shape = Mine(); println("${b.area()} ${s} ${s.name} ${m.area()} ${m.name}"); return 0 }
"""),
    "generic": ("""package demo
public interface Cmp<T> { func cmp(o: T): Bool }
public class Cell<T> where T <: ToString {
    public var v: T
    public init(v: T) { this.v = v }
    public func map<R>(f: (T) -> R): Cell<R> where R <: ToString { Cell<R>(f(v)) }
    public func show(): String { "[${v}]" }
}
public struct Pair<A, B> { public let a: A; public let b: B; public init(a: A, b: B) { this.a = a; this.b = b } }
public func pick<T>(x: T, y: T, first!: Bool = true): T where T <: Comparable<T> { if (first && x > y) { x } else { y } }
public func fold<T, R>(xs: Array<T>, z: R, f: (R, T) -> R): R { var r = z; for (x in xs) { r = f(r, x) }; r }
""", """import demo.*
class N <: Cmp<N> { public func cmp(o: N): Bool { true } }
main(): Int64 { let b = Cell<Int64>(3).map<String>({ x => "n${x}" }); let p = Pair<Int64, String>(1, "z"); println(b.show() + p.b + "${pick(4, 2)} ${pick("a", "b", first: false)} ${fold<Int64, Int64>([1, 2, 3], p.a, { a, x => a + x })} ${N().cmp(N())}"); return 0 }
"""),
    "enum": ("""package demo
public enum Tree<T> { | Leaf(T) | Node(Tree<T>, Tree<T>) | Nil
    public func size(): Int64 { match (this) { case Leaf(_) => 1 case Node(l, r) => l.size() + r.size() case Nil => 0 } }
}
public enum Color { | Red | Green | RGB(UInt8, UInt8, UInt8) | ... }
public func code<T>(c: Color, t: T): Int64 { match (c) { case Red => 1 case Green => 2 case RGB(r, _, _) where r > 3 => Int64(r) case _ => 9 } }
public func kind<T>(x: T): String { match (x) { case i: Int64 => "int" case s: String => "str" case _ => "other" } }
public func opt<T>(x: Option<T>, d: T): T { if (let Some(v) <- x) { v } else { x ?? d } }
""", """import demo.*
main(): Int64 { let t = Tree<Int64>.Node(Leaf(1), Node(Leaf(2), Nil)); println("${t.size()} ${code<Int64>(RGB(7, 1, 1), 1)} ${code<Bool>(Red, true)} ${kind<String>("")} ${kind<Bool>(true)} ${opt<Int64>(None, 4)}"); match (Color.Green) { case Red => 1 case _ => 2 }; return 0 }
"""),
    "struct": ("""package demo
public const LIMIT: Int64 = 40 + 2
public const NAME = "const"
public const PT = Point(1, 2)
public struct Point <: Equatable<Point> {
    public let x: Int64
    public var y: Int64
    public const init(x: Int64, y: Int64) { this.x = x; this.y = y }
    public operator func +(o: Point): Point { Point(x + o.x, y + o.y) }
    public operator func ==(o: Point): Bool { x == o.x && y == o.y }
    public operator func !=(o: Point): Bool { !(this == o) }
    public operator func [](i: Int64): Int64 { if (i == 0) { x } else { y } }
    public operator func ()(k: Int64): Int64 { x * k }
    public mut func move(d: Int64): Unit { y += d }
    public const func sum(): Int64 { x + y }
}
public const func twice(n: Int64): Int64 { if (n > LIMIT) { n } else { n * 2 } }
""", """import demo.*
const Z = twice(LIMIT) + PT.sum()
main(): Int64 { var p = PT + Point(3, 4); p.move(2); println("${Z} ${p.sum()} ${p[1]} ${p(3)} ${p == PT} ${p != PT} ${NAME}"); let a: VArray<Int64, $3> = VArray<Int64, $3>(repeat: LIMIT); return a[0] - 42 }
"""),
    "extend": ("""package demo
public interface Loud { func loud(): String { "loud" } static func tag(): Int64 }
extend Int64 <: Loud { public func loud(): String { "${this}!" } public static func tag(): Int64 { 7 } }
extend<T> Array<T> <: Loud where T <: ToString { public static func tag(): Int64 { 8 } }
public interface Twice { func twice(): String; prop len2: Int64 }
extend String <: Twice { public func twice(): String { this + this }; public prop len2: Int64 { get() { size * 2 } } }
public type Fn = (Int64, Int64) -> Int64
public type Arr<T> = Array<T>
public func apply(f: Fn, a: Int64, b!: Int64 = a): Int64 { f(a, b) }
public func tagOf<T>(): Int64 where T <: Loud { T.tag() }
public func adder(n: Int64): (Int64) -> Int64 { { x => x + n } }
public func tup(x: Int64): (Int64, String) { (x, "t") }
""", """import demo.*
main(): Int64 { let a: Arr<Int64> = [1, 2]; let (n, s) = tup(3); println("${3.loud()} ${a.loud()} ${"ab".twice()} ${"ab".len2} ${apply({ x, y => x * y }, 4)} ${tagOf<Int64>()} ${tagOf<Array<Int64>>()} ${adder(2)(n)} ${s}"); return 0 }
"""),
    "frozen": ("""package demo
public class Res <: Resource { public var open = true; public init() {}; public func isClosed(): Bool { !open }; public func close(): Unit { open = false } }
public class MyErr <: Exception { public let k: Int64; public init(k: Int64) { super("my ${k}"); this.k = k } }
@Frozen
public func loops(n: Int64): Int64 { var s = 0; var i = 0; while (i < n) { i++; if (i == 2) { continue }; if (i > 8) { break }; s += i }; do { s -= 1 } while (s > 20); for (k in 0..=n : 2) { s += k }; s }
@Frozen
public func guarded(k: Int64): String { try { try (r = Res()) { if (k > 1) { throw MyErr(k) }; r.isClosed() }; "ok" } catch (e: MyErr) { e.message } catch (_: Exception) { "?" } finally { () } }
@Frozen
public func conv(x: Int64): Float64 { let a = [x, x + 1]; let t = (a[0], Float64(a[1])); let f = { y: Float64 => y / 2.0 }; let r: Any = x; if (r is Int64) { f(t[1]) } else { (r as Float64) ?? 0.5 } }
@Frozen
public func spawned(x: Int64): Int64 { let f = spawn { => x << 2 | 1 }; f.get() }
@Deprecated[message: "old", since: "1"]
public func old(): Rune { r'x' }
""", """import demo.*
main(): Int64 { println("${loops(5)} ${guarded(1)} ${guarded(3)} ${conv(7)} ${spawned(2)} ${old()}"); return 0 }
"""),
    "anno": ("""package demo
@Annotation
public class Info { public let n: Int64; public let s: String; public const init(n: Int64, s!: String = "d") { this.n = n; this.s = s } }
@Info[3, s: "cls"]
public class Marked { @Info[4] public var f: Int64 = 1; @Info[5] public func g(@Info[6] x: Int64): Int64 { x + f }; public init() {} }
foreign func getpid(): Int32
@C
public struct Raw { public var a: Int32 = 1; public var p: CPointer<UInt8> = CPointer<UInt8>() ; public init() {} }
@C
public func cb(x: Int32): Int32 { x + 1 }
public func pid(): Bool { unsafe { getpid() > 0 } }
public let handler: CFunc<(Int32) -> Int32> = cb
public unsafe func rawSum(r: Raw): Int32 { r.a + (if (r.p.isNull()) { 1 } else { 2 }) }
""", """import demo.*
@Info[9]
class Local { let m = Marked() }
main(): Int64 { let r = Raw(); unsafe { println("${Local().m.g(2)} ${pid()} ${handler(4)} ${rawSum(r)} ${cb(1)}") }; return 0 }
"""),
}

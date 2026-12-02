part of 'vault_database.dart';

// This adapter serializes the remaining sqflite calls with native Rust calls.
// Close the sqflite connection before Rust opens the same file.
class _BetaVaultDatabase implements Database {
  _BetaVaultDatabase(this._owner, this._factory, this.path);

  final VaultDatabase _owner;
  final DatabaseFactory _factory;
  @override
  final String path;
  @override
  bool get isOpen => !_closed;
  @override
  Database get database => this;

  Database? _connection;
  bool _closed = false;

  Future<T> _run<T>(Future<T> Function(Database) call) =>
      _owner._queueRustItems(() async {
        if (_closed) throw StateError('保险库数据库已关闭');
        final db = _connection ??= await _factory.openDatabase(
          path,
          options: OpenDatabaseOptions(
            singleInstance: false,
            onConfigure: VaultDatabase._configure,
          ),
        );
        return call(db);
      });

  Future<void> _closeConnection() async {
    final db = _connection;
    if (db != null) await db.close();
    _connection = null;
  }

  @override
  Future<void> close() => _owner._queueRustItems(() async {
    await _closeConnection();
    _closed = true;
  });

  @override
  Future<T> transaction<T>(
    Future<T> Function(Transaction) action, {
    bool? exclusive,
  }) => _run((db) => db.transaction(action, exclusive: exclusive));

  @override
  Future<T> readTransaction<T>(Future<T> Function(Transaction) action) =>
      _run((db) => db.readTransaction(action));

  @override
  Future<void> execute(String sql, [List<Object?>? arguments]) =>
      _run((db) => db.execute(sql, arguments));

  @override
  Future<List<Map<String, Object?>>> rawQuery(
    String sql, [
    List<Object?>? arguments,
  ]) => _run((db) => db.rawQuery(sql, arguments));

  @override
  Future<int> rawInsert(String sql, [List<Object?>? arguments]) =>
      _run((db) => db.rawInsert(sql, arguments));
  @override
  Future<int> rawUpdate(String sql, [List<Object?>? arguments]) =>
      _run((db) => db.rawUpdate(sql, arguments));
  @override
  Future<int> rawDelete(String sql, [List<Object?>? arguments]) =>
      _run((db) => db.rawDelete(sql, arguments));

  @override
  Future<List<Map<String, Object?>>> query(
    String table, {
    bool? distinct,
    List<String>? columns,
    String? where,
    List<Object?>? whereArgs,
    String? groupBy,
    String? having,
    String? orderBy,
    int? limit,
    int? offset,
  }) => _run(
    (db) => db.query(
      table,
      distinct: distinct,
      columns: columns,
      where: where,
      whereArgs: whereArgs,
      groupBy: groupBy,
      having: having,
      orderBy: orderBy,
      limit: limit,
      offset: offset,
    ),
  );

  @override
  Future<int> insert(
    String table,
    Map<String, Object?> values, {
    String? nullColumnHack,
    ConflictAlgorithm? conflictAlgorithm,
  }) => _run(
    (db) => db.insert(
      table,
      values,
      nullColumnHack: nullColumnHack,
      conflictAlgorithm: conflictAlgorithm,
    ),
  );

  @override
  Future<int> update(
    String table,
    Map<String, Object?> values, {
    String? where,
    List<Object?>? whereArgs,
    ConflictAlgorithm? conflictAlgorithm,
  }) => _run(
    (db) => db.update(
      table,
      values,
      where: where,
      whereArgs: whereArgs,
      conflictAlgorithm: conflictAlgorithm,
    ),
  );

  @override
  Future<int> delete(String table, {String? where, List<Object?>? whereArgs}) =>
      _run((db) => db.delete(table, where: where, whereArgs: whereArgs));

  // Cursors and batches must stay within a single connection's lifetime.
  @override
  Batch batch() =>
      throw UnsupportedError('Use a batch inside a vault transaction');

  @override
  Future<QueryCursor> rawQueryCursor(
    String sql,
    List<Object?>? arguments, {
    int? bufferSize,
  }) => throw UnsupportedError(
    'Use rawQuery or a cursor inside a vault transaction',
  );

  @override
  Future<QueryCursor> queryCursor(
    String table, {
    bool? distinct,
    List<String>? columns,
    String? where,
    List<Object?>? whereArgs,
    String? groupBy,
    String? having,
    String? orderBy,
    int? limit,
    int? offset,
    int? bufferSize,
  }) => throw UnsupportedError(
    'Use query or a cursor inside a vault transaction',
  );

  @override
  Future<T> devInvokeMethod<T>(String method, [Object? arguments]) =>
      throw UnsupportedError('Development-only sqflite invocation');

  @override
  Future<T> devInvokeSqlMethod<T>(
    String method,
    String sql, [
    List<Object?>? arguments,
  ]) => throw UnsupportedError('Development-only sqflite invocation');
}
